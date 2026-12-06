"""Development-only fixed-scope AI-OS acquisition for an owner-local worker.

Not a CLI, HTTP endpoint, Mesh grant or runtime loader. The caller must
independently approve the exact config digest and source scope. Use only in
a synchronous, single-threaded Linux worker with external resource controls.
"""
from collections.abc import Mapping
from dataclasses import dataclass, field
import hmac
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from types import MappingProxyType

from . import headless, wiki

RECORDS = (
    "Directive.md",
    "Operational Roles.md",
    "Directory Mapping.md",
    "Memory.md",
    "Repositories.md",
    "apps-and-services.md",
    "AI-OS/CORE/MASTER_INDEX.md",
    "AI-OS/CORE/AGENTS.md",
)
MAX_MANIFEST = 8192
MAX_RECORD = 512 * 1024
MAX_TOTAL = 2 * 1024 * 1024
DEADLINE = 60
PER_READ = 10
BOUNDED_HELPER_VERSION = "gc-services 0.3.11-dev"


class AcquisitionRefused(ValueError):
    """Sanitized refusal, without record bytes, paths or credentials."""


@dataclass(frozen=True, slots=True)
class ContextSnapshot(Mapping):
    _records: Mapping = field(repr=False)

    def __getitem__(self, key):
        return self._records[key]

    def __iter__(self):
        return iter(self._records)

    def __len__(self):
        return len(self._records)


def refuse():
    return AcquisitionRefused("AI-OS context acquisition refused")


def approved_files(raw):
    manifest = headless.decode(raw)
    if (type(manifest) is not dict or set(manifest) != {"schema_version", "files"}
            or type(manifest["schema_version"]) is not int or manifest["schema_version"] != 1):
        raise refuse()
    files = manifest["files"]
    if (type(files) is not dict or set(files) != set(RECORDS)
            or any(type(digest) is not str or not wiki.SHA.fullmatch(digest)
                   for digest in files.values())):
        raise refuse()
    return files


class BoundedSnapshotHelper(headless.Helper):
    """Development-only exact-version profile; no legacy fallback."""

    def version(self):
        with tempfile.TemporaryDirectory(prefix="ucli-context-version-") as d:
            if self.run(["--version"], 5, d).decode("utf-8").strip() != BOUNDED_HELPER_VERSION:
                raise ValueError("unqualified bounded helper version")


def acquire_context(config_path, approved_config_sha256, *, approved=False):
    """Existing 0.3.10 profile; scheduled audit remains unchanged."""
    return _acquire_context(config_path, approved_config_sha256, approved, False)


def acquire_bounded_context(config_path, approved_config_sha256, *, approved=False):
    """Explicit 0.3.11-dev profile, independently pinned private config.

    No downgrade, version auto-selection, or retry. Synthetic qualification
    only; this entry does not grant a new real-source authorization.
    """
    return _acquire_context(config_path, approved_config_sha256, approved, True)


def _acquire_context(config_path, approved_config_sha256, approved, bounded):
    """Return an immutable mapping of approved bytes; no output or caching.

    The independently supplied config pin binds root, manifest and helper.
    The caller's approval flag is only a local gate, not a substitute for
    authorization. No request-controlled paths, roots, digests or callbacks.
    """
    if not sys.platform.startswith("linux") or approved is not True:
        raise refuse()
    try:
        if (type(approved_config_sha256) is not str
                or not wiki.SHA.fullmatch(approved_config_sha256)):
            raise refuse()
        config = headless.private(config_path, MAX_MANIFEST)
        if not hmac.compare_digest(headless.sha(config), approved_config_sha256):
            raise refuse()
        values = headless.config_values(headless.decode(config))
        manifest = headless.private(values["manifest"], MAX_MANIFEST)
        if not hmac.compare_digest(headless.sha(manifest), values["manifest_sha256"]):
            raise refuse()
        expected = approved_files(manifest)
        deadline = time.monotonic() + DEADLINE
        helper_type = BoundedSnapshotHelper if bounded else headless.Helper
        helper = helper_type(values["dav_root"], values["helper_sha256"], Path.home())
        helper.version()
        records = {}
        remaining = MAX_TOTAL
        for name in RECORDS:
            allowance = min(MAX_RECORD, remaining)
            timeout = min(PER_READ, deadline - time.monotonic())
            if allowance < 1 or timeout <= 0:
                raise refuse()
            with tempfile.TemporaryDirectory(prefix="ucli-context-") as workspace:
                output = Path(workspace) / "response"
                # Metadata needs a small allowance even when the remaining
                # document budget is tiny. Reject oversized content before
                # reading it into this worker. Child output files are capped.
                args = ["transfer", "opencloud", "snapshot", "--path",
                        values["dav_root"] + "/" + name, "--output", str(output)]
                if bounded:
                    # The helper itself receives the smaller remaining
                    # document allowance, not the metadata file allowance.
                    args += ["--max-bytes", str(allowance)]
                meta = helper.run(
                    args, timeout, workspace,
                    output_limit=max(MAX_MANIFEST, allowance),
                )
                if len(meta) > MAX_MANIFEST:
                    raise refuse()
                raw = wiki.bounded(output, allowance)
                headless.snapshot(raw, meta)
                if not hmac.compare_digest(headless.sha(raw), expected[name]):
                    raise refuse()
                text = raw.decode("utf-8")
                if not text.strip() or "\x00" in text:
                    raise refuse()
                records[name] = raw
                remaining -= len(raw)
        if time.monotonic() >= deadline:
            raise refuse()
        return ContextSnapshot(MappingProxyType(records))
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError,
            subprocess.SubprocessError):
        raise refuse() from None
