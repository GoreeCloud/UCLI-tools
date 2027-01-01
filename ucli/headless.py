"""Owner-local, read-only wiki audit in GoreeCloud Drive via a pinned enrolled helper.

No remote execution grant, scheduler, credential retrieval, or arbitrary URL.
Only approved document bytes may contribute link targets.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time

from . import wiki

ROOT = re.compile(r"/dav/spaces/[A-Za-z0-9$-]{1,160}")
MAX_CALLS = 1024
MAX_LISTS = 256
DEADLINE = 240
# Exact reviewed helper releases. The configuration still pins one exact digest.
# 0.3.18-dev only drops the name of the earlier store. 0.3.17-dev is the first version that was used with the live GoreeCloud Drive. Earlier ones cannot
# read a whole Drive.
# 0.3.23-dev preserves the reviewed scoped reads and adds guarded folder rename
# and exclusive creation; the retired temporary PDF dispatch is absent.
HELPER_VERSIONS = frozenset({"gc-services 0.3.17-dev", "gc-services 0.3.18-dev", "gc-services 0.3.23-dev"})


def decode(raw):
    return json.loads(raw, object_pairs_hook=wiki.pairs)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def private(path, limit):
    path = Path(path)
    info = wiki.kind(path)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o600 or info.st_nlink != 1:
        raise ValueError("private input required")
    return wiki.bounded(path, limit)


def manifest_entries(model):
    if not isinstance(model, dict) or set(model) != {"schema_version", "files"} or type(model["schema_version"]) is not int or model["schema_version"] != 1:
        raise ValueError("invalid manifest")
    files = model["files"]
    if not isinstance(files, dict) or not 1 <= len(files) <= wiki.MAX_FILES:
        raise ValueError("invalid inventory")
    groups = {}
    folded = set()
    for rel, digest in files.items():
        parts = wiki.components(rel)
        if len(parts) != 3 or parts[0] != "AI-OS" or not rel.endswith(".md") or rel.casefold() in folded or not isinstance(digest, str) or not wiki.SHA.fullmatch(digest):
            raise ValueError("invalid wiki entry")
        folded.add(rel.casefold())
        groups.setdefault("/".join(parts[:-1]), {})[parts[-1]] = "file"
    groups["AI-OS"] = {p.split("/")[1]: "folder" for p in groups}
    return files, groups


def listing(raw):
    model = decode(raw)
    if not isinstance(model, dict) or set(model) != {"entries", "depth", "count"} or type(model["depth"]) is not int or model["depth"] != 1 or type(model["count"]) is not int or not isinstance(model["entries"], list) or model["count"] != len(model["entries"]) or not 0 <= model["count"] <= wiki.MAX_FILES:
        raise ValueError("invalid listing")
    result = {}
    folded = set()
    for item in model["entries"]:
        if not isinstance(item, dict) or set(item) != {"name", "type"}:
            raise ValueError("invalid listing entry")
        name, kind = item["name"], item["type"]
        # Unrelated legitimate names may contain spaces; never accept a path.
        if len(wiki.components(name)) != 1 or name.casefold() in folded or kind not in ("file", "folder"):
            raise ValueError("invalid listing name")
        folded.add(name.casefold())
        result[name] = kind
    return result


def snapshot(raw, metadata):
    m = decode(metadata)
    if not isinstance(m, dict) or set(m) != {"etag", "file_id", "sha256", "size"} or type(m["size"]) is not int or m["size"] != len(raw) or len(raw) > wiki.MAX_BYTES or m["sha256"] != sha(raw) or not all(isinstance(m[k], str) and 0 < len(m[k]) <= 1024 for k in ("etag", "file_id")):
        raise ValueError("invalid snapshot receipt")
    return raw


def receipt():
    return dict(schema_version=1, ok=False, status="refused",
                files_expected=0, files_verified=0, changed=0, missing=0,
                unexpected=0, links_checked=0, links_missing=0,
                links_invalid=0, links_skipped=0, inventories_verified=0,
                inventories_changed=0, snapshot_atomic=False)


def audit(model, transport):
    """Transport is injected for synthetic tests; only list/snapshot operations."""
    result = receipt()
    try:
        files, groups = manifest_entries(model)
        result["files_expected"] = len(files)
        deadline = time.monotonic() + DEADLINE
        calls = 0
        cache = {}

        def call(op, rel):
            nonlocal calls
            if rel:
                wiki.components(rel)
            calls += 1
            remaining = deadline - time.monotonic()
            if calls > MAX_CALLS or remaining <= 0:
                raise TimeoutError("audit budget")
            raw, meta = transport(op, rel, min(25, remaining))
            if not isinstance(raw, bytes) or not isinstance(meta, bytes) or len(raw) > wiki.MAX_BYTES or len(meta) > wiki.MAX_BYTES:
                raise ValueError("invalid response")
            return listing(raw) if op == "list" else snapshot(raw, meta)

        def directory(rel):
            if rel in cache:
                return cache[rel]
            if len(cache) >= MAX_LISTS:
                raise ValueError("listing budget")
            if rel:
                parent, _, name = rel.rpartition("/")
                if directory(parent).get(name) != "folder":
                    raise FileNotFoundError("directory absent")
            cache[rel] = call("list", rel)
            return cache[rel]

        # No read of unexpected wiki entries or links from changed documents.
        before = {}
        for folder, expected in sorted(groups.items()):
            actual = directory(folder)
            before[folder] = actual
            result["unexpected"] += len(actual.keys() - expected.keys())
            if folder == "AI-OS" and any(actual.get(k) != v for k, v in expected.items()):
                raise ValueError("wiki category missing")
        total = 0
        for rel, digest in sorted(files.items()):
            parent, _, name = rel.rpartition("/")
            if before[parent].get(name) != "file":
                result["missing"] += 1
                continue
            raw = call("snapshot", rel)
            total += len(raw)
            if total > wiki.MAX_TOTAL:
                raise ValueError("byte budget")
            if sha(raw) != digest:
                result["changed"] += 1
                continue
            text = raw.decode("utf-8")
            result["files_verified"] += 1
            for match in wiki.LINK.finditer(text):
                if result["links_checked"] + result["links_skipped"] + result["links_invalid"] >= wiki.MAX_LINKS:
                    raise ValueError("link budget")
                try:
                    parts = wiki.link_parts(match.group(1), parent.split("/"))
                except ValueError:
                    result["links_invalid"] += 1
                    continue
                if parts is None:
                    result["links_skipped"] += 1
                    continue
                result["links_checked"] += 1
                if not parts:
                    continue
                try:
                    actual = directory("/".join(parts[:-1]))
                    if parts[-1] not in actual:
                        result["links_missing"] += 1
                except FileNotFoundError:
                    result["links_missing"] += 1
        for folder, expected in sorted(groups.items()):
            after = call("list", folder)
            if after != before[folder]:
                result["inventories_changed"] += 1
            if after == before[folder] == expected:
                result["inventories_verified"] += 1
        if time.monotonic() >= deadline:
            raise TimeoutError("audit deadline")
        result["status"] = "complete"
        result["ok"] = result["files_verified"] == len(files) and result["inventories_verified"] == len(groups) and not any(result[k] for k in ("changed", "missing", "unexpected", "links_missing", "links_invalid", "inventories_changed"))
    except (OSError, ValueError, RuntimeError, RecursionError, subprocess.SubprocessError):
        pass
    return result


def config_values(model):
    if not isinstance(model, dict) or set(model) != {"schema_version", "dav_root", "manifest", "manifest_sha256", "helper_sha256"} or type(model["schema_version"]) is not int or model["schema_version"] != 1:
        raise ValueError("invalid config")
    if not isinstance(model["dav_root"], str) or not ROOT.fullmatch(model["dav_root"]):
        raise ValueError("invalid root")
    if not isinstance(model["manifest"], str) or not Path(model["manifest"]).is_absolute():
        raise ValueError("absolute manifest required")
    for key in ("manifest_sha256", "helper_sha256"):
        if not isinstance(model[key], str) or not wiki.SHA.fullmatch(model[key]):
            raise ValueError("invalid digest")
    return model


class Helper:
    FILE_LIMIT = wiki.MAX_BYTES

    def __init__(self, root, digest, home):
        self.root = root
        self.home = home
        self.path = home / ".local/bin/gc-services"
        self.digest = digest
        self.verify()

    def verify(self):
        info = wiki.kind(self.path)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != 0o700 or info.st_nlink != 1 or sha(wiki.bounded(self.path, wiki.MAX_BYTES)) != self.digest:
            raise ValueError("unqualified helper")

    def run(self, args, timeout, directory):
        # Linux-only, synchronous single-threaded owner CLI. Child file writes
        # (including stdout/stderr) are bounded; no caller-chosen executable.
        import resource

        def limit():
            os.umask(0o077)
            resource.setrlimit(resource.RLIMIT_FSIZE, (self.FILE_LIMIT, self.FILE_LIMIT))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))

        self.verify()
        env = {"HOME": str(self.home), "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
        with tempfile.TemporaryFile(dir=directory) as stdout, tempfile.TemporaryFile(dir=directory) as stderr:
            p = subprocess.run([str(self.path), *args], stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                               env=env, cwd=directory, timeout=timeout, check=False, preexec_fn=limit)
            if p.returncode or stderr.tell():
                raise RuntimeError("helper refused")
            stdout.seek(0)
            raw = stdout.read(wiki.MAX_BYTES + 1)
            if len(raw) > wiki.MAX_BYTES:
                raise ValueError("helper output too large")
            return raw

    def version(self):
        with tempfile.TemporaryDirectory(prefix="ucli-wiki-") as d:
            if self.run(["--version"], 5, d).decode("utf-8").strip() not in HELPER_VERSIONS:
                raise ValueError("unqualified helper version")

    def __call__(self, op, rel, timeout):
        if op not in ("list", "snapshot"):
            raise ValueError("unsupported read")
        if rel:
            wiki.components(rel)
        with tempfile.TemporaryDirectory(prefix="ucli-wiki-") as d:
            output = Path(d) / "response"
            meta = self.run(["transfer", "drive", op, "--path", self.root + ("/" + rel if rel else ""), "--output", str(output)], timeout, d)
            raw = wiki.bounded(output, wiki.MAX_BYTES)
            return raw, meta if op == "snapshot" else b""


def audit_drive(config):
    if not sys.platform.startswith("linux"):
        return receipt()
    try:
        model = config_values(decode(private(config, 8192)))
        raw = private(model["manifest"], wiki.MAX_BYTES)
        if sha(raw) != model["manifest_sha256"]:
            raise ValueError("baseline mismatch")
        manifest = decode(raw)
        manifest_entries(manifest)
        helper = Helper(model["dav_root"], model["helper_sha256"], Path.home())
        helper.version()
        return audit(manifest, helper)
    except (OSError, ValueError, RuntimeError, RecursionError, subprocess.SubprocessError):
        return receipt()
