"""Read-only checks over local folders. Never changes a file or prints a secret."""
import re
from pathlib import Path

from .files import BYTE_LIMIT, LIMIT, digest, open_regular, walk
from .text import read

SHOWN = 200
SCAN_FILE = 2 * 1024 * 1024
COMPARE_LIMIT = 4 * BYTE_LIMIT
SUM_LINE = re.compile(r"([0-9A-Fa-f]{64}) [ *]([^\r\n]+)")

# (kind, pattern, group holding a value that may be a placeholder)
SECRETS = tuple((kind, re.compile(pattern), group) for kind, pattern, group in (
    ("private-key", r"-----BEGIN (?:[A-Z0-9]{1,20} ){0,3}PRIVATE KEY(?: BLOCK)?-----", 0),
    ("github-token", r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})", 0),
    ("gitlab-token", r"\bglpat-[A-Za-z0-9_-]{20,64}", 0),
    ("aws-access-key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", 0),
    ("google-api-key", r"\bAIza[A-Za-z0-9_-]{35}", 0),
    ("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,250}", 0),
    ("stripe-key", r"\b[rs]k_live_[A-Za-z0-9]{16,250}", 0),
    ("npm-token", r"\bnpm_[A-Za-z0-9]{36}\b", 0),
    ("anthropic-key", r"\bsk-ant-[A-Za-z0-9_-]{20,250}", 0),
    ("json-web-token", r"\beyJ[A-Za-z0-9_-]{10,2000}\.eyJ[A-Za-z0-9_-]{10,4000}\.[A-Za-z0-9_-]{10,2000}", 0),
    ("password-in-url", r"\b[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s/:@\"'<>]{1,100}:([^\s/@\"'<>]{3,200})@", 1),
    ("assigned-secret", r"(?i)(?:password|passwd|secret(?:[_-]?key)?|api[_-]?key|token)"
                        r"[\"']?[ \t]{0,5}[:=][ \t]{0,5}[\"']([^\"'\s]{8,200})[\"']", 1),
))
PLACEHOLDER = re.compile(r"(?i)example|changeme|change-me|placeholder|your[_-]|dummy|redacted|fixture|synthetic|xxx|\*\*\*|\.\.\.|[${<%]")


def _relative(root):
    base = Path(root)
    return {path.relative_to(base).as_posix(): (path, info.st_size) for path, info in walk(base)}


LABELS = {"password", "passwd", "secret", "token", "api_key", "api-key", "apikey"}


def _placeholder(value):
    return bool(PLACEHOLDER.search(value)) or len(set(value)) < 4 or value.lower() in LABELS


def secret_matches(content):
    """Yield (kind, certainty, line, matched text). Callers must not print the text."""
    for kind, pattern, group in SECRETS:
        for match in pattern.finditer(content):
            value = match.group(group)
            if group and _placeholder(value):
                continue
            yield kind, "possible" if group else "likely", content.count("\n", 0, match.start()) + 1, value


def secret_scan(root):
    """Report kind, file and line of likely credentials, never the value."""
    base = Path(root)
    findings, total, scanned, binary, large, used = [], 0, 0, 0, 0, 0
    for path, info in walk(base, skip=(".git",)):
        if info.st_size > SCAN_FILE:
            large += 1
            continue
        with open_regular(path, info) as stream:
            data = stream.read(SCAN_FILE + 1)
        if len(data) > SCAN_FILE:
            raise ValueError("file grew during scan")
        used += len(data)
        if used > BYTE_LIMIT:
            raise ValueError("scan exceeds 256 MiB budget")
        if b"\0" in data:
            binary += 1
            continue
        scanned += 1
        content = data.decode("utf-8", errors="replace")
        for kind, certainty, line, _ in secret_matches(content):
            total += 1
            if len(findings) < SHOWN:
                findings.append({"file": path.relative_to(base).as_posix(), "line": line, "kind": kind,
                                 "certainty": certainty})
    findings.sort(key=lambda row: (row["file"], row["line"], row["kind"]))
    return {"ok": not total and not large, "findings_total": total, "findings": findings,
            "files_scanned": scanned, "binary_files_skipped": binary, "large_files_skipped": large,
            "git_history_scanned": False}


def tree_compare(left, right):
    """Compare regular files in two folders by relative path, size and SHA-256."""
    a, b = _relative(left), _relative(right)
    both = sorted(a.keys() & b.keys())
    if sum(a[name][1] * 2 for name in both if a[name][1] == b[name][1]) > COMPARE_LIMIT:
        raise ValueError("comparison exceeds 1 GiB hashing budget")
    changed = [name for name in both if a[name][1] != b[name][1]
               or digest(a[name][0])["sha256"] != digest(b[name][0])["sha256"]]
    only_left, only_right = sorted(a.keys() - b.keys()), sorted(b.keys() - a.keys())
    return {"ok": not (changed or only_left or only_right), "same": len(both) - len(changed),
            "changed_total": len(changed), "only_left_total": len(only_left), "only_right_total": len(only_right),
            "changed": changed[:SHOWN], "only_left": only_left[:SHOWN], "only_right": only_right[:SHOWN],
            "links_and_empty_folders_compared": False}


def verify_sums(path):
    """Check a SHA256SUMS file against the files beside it."""
    sums = Path(path)
    entries = {}
    for number, line in enumerate(read(sums).split("\n"), 1):
        line = line.removesuffix("\r")
        if not line:
            continue
        match = SUM_LINE.fullmatch(line)
        if match is None:
            raise ValueError(f"line {number} is not a SHA-256 entry")
        name = match[2]
        parts = name.removeprefix("./").split("/")
        if "\\" in name or ":" in name or any(part in ("", ".", "..") for part in parts):
            raise ValueError(f"line {number} names a file outside this folder")
        name = "/".join(parts)
        if name in entries:
            raise ValueError(f"line {number} repeats a file")
        entries[name] = match[1].lower()
        if len(entries) > LIMIT:
            raise ValueError("checksum list exceeds 10000 entries")
    if not entries:
        raise ValueError("checksum list is empty")
    failed, missing = [], []
    for name, expected in sorted(entries.items()):
        target = sums.parent
        try:
            for part in name.split("/"):
                target = target / part
                if target.is_symlink():
                    raise ValueError("links are not followed")
            if digest(target)["sha256"] != expected:
                failed.append(name)
        except FileNotFoundError:
            missing.append(name)
        except (OSError, ValueError):
            failed.append(name)
    return {"ok": not (failed or missing), "entries": len(entries),
            "verified": len(entries) - len(failed) - len(missing),
            "failed_total": len(failed), "missing_total": len(missing),
            "failed": failed[:SHOWN], "missing": missing[:SHOWN]}
