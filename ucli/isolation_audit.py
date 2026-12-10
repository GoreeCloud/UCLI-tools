"""Bounded offline deployment-isolation screening; never a security verdict."""
import hashlib
import io
import re
import struct
import zipfile

from . import zip_audit

MAX_TEXT = 1024 * 1024
MAX_SCAN = 32 * 1024 * 1024
DOMAIN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.ASCII)
CREDENTIAL = re.compile(rb"gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,}|-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")
NETWORK = re.compile(rb"\b(?:API_URL|BASE_URL|SERVER_URL|SYNC_URL|DATABASE_URL|ENDPOINT)[ \t]*[:=][^\r\n]{0,2048}https?://", re.I)


def audit(path, domain):
    """Inspect a reviewed archive snapshot; report counts, never matching values."""
    if not isinstance(domain, str) or not DOMAIN.fullmatch(domain.lower()):
        raise ValueError("invalid non-secret domain suffix")
    owner = re.compile(rb"(?<![a-z0-9_-])" + re.escape(domain.lower().encode("ascii")) + rb"(?![a-z0-9_.-])", re.I)
    raw = zip_audit._snapshot(path)
    counts = dict(owner_domain_files=0, credential_shape_files=0, network_default_files=0)
    result = dict(schema_version=1, kind="ucli-isolation-screen", archive_sha256=hashlib.sha256(raw).hexdigest(),
                  security_verdict=False, runtime_verified=False, history_verified=False,
                  binary_or_non_utf8_files=0, oversized_or_budget_files=0, scanned_text_files=0)
    used = 0
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            metadata = zip_audit._audit(archive.infolist(), len(raw))
            if not metadata["ok"]:
                return dict(result, **counts, ok=False, coverage="rejected_metadata",
                            findings=metadata["findings"])
            for entry in archive.infolist():
                if entry.is_dir():
                    continue
                if entry.file_size > MAX_TEXT or used + entry.file_size > MAX_SCAN:
                    result["oversized_or_budget_files"] += 1
                    continue
                with archive.open(entry) as source:
                    data = source.read(MAX_TEXT + 1)
                if len(data) != entry.file_size:
                    raise ValueError("invalid member size")
                used += len(data)
                if b"\x00" in data:
                    result["binary_or_non_utf8_files"] += 1
                    continue
                try:
                    data.decode("utf-8")
                except UnicodeDecodeError:
                    result["binary_or_non_utf8_files"] += 1
                    continue
                result["scanned_text_files"] += 1
                for name, pattern in (("owner_domain_files", owner), ("credential_shape_files", CREDENTIAL),
                                      ("network_default_files", NETWORK)):
                    counts[name] += bool(pattern.search(data))
    except (OSError, zipfile.BadZipFile, RuntimeError, NotImplementedError, UnicodeError,
            OverflowError, struct.error, ValueError):
        raise ValueError("archive payload screening failed") from None
    limited = result["oversized_or_budget_files"] or result["binary_or_non_utf8_files"]
    return dict(result, **counts, coverage="limited" if limited else "eligible_archive_text",
                findings=[key for key, count in counts.items() if count],
                ok=bool(result["scanned_text_files"]) and not limited and not any(counts.values()))
