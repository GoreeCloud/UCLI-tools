"""Independent owner-local managed launcher; no remote execution interface."""
import hashlib
import json
import os
import sys
from pathlib import Path

from . import activation, manifest, selection, runtime_guard, native_guard

LIMIT = 65536
BOOT = ("import runpy,sys;sys.path.insert(0,sys.argv.pop(1));"
        "runpy.run_module('ucli',run_name='__main__')")


def _read_private(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        if not selection._private(os.fstat(stream.fileno())):
            raise ValueError("private regular file required")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("private file exceeds limit")
    return data


def _runtime():
    # Pin actual interpreter bytes and environment entrypoint separately.
    executable = Path(sys.executable)
    resolved = executable.resolve(strict=True)
    with resolved.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    return {"entrypoint": str(executable), "sha256": digest,
            "version": list(sys.version_info[:3]), "prefix": sys.prefix,
            "import_tree": runtime_guard.fingerprint(),
            "native_mappings": native_guard.fingerprint()}


def _policy(path, digest):
    if not selection._hex(digest, 64):
        raise ValueError("independent policy digest required")
    raw = _read_private(path, LIMIT)
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("launcher policy digest mismatch")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=manifest.unique_pairs)
    if (not isinstance(obj, dict) or set(obj) != {"schema_version", "runtime", "releases"}
            or type(obj["schema_version"]) is not int or obj["schema_version"] != 3):
        raise ValueError("launcher policy schema mismatch")
    runtime_guard.require_runtime(obj["runtime"], _runtime)
    releases = obj["releases"]
    if not isinstance(releases, dict) or not 1 <= len(releases) <= 64:
        raise ValueError("invalid launcher release policy")
    for slot, ref in releases.items():
        if not selection._hex(slot, 40) or not isinstance(ref, dict) or set(ref) != {"approval_sha256", "catalog_sha256"}:
            raise ValueError("invalid launcher release reference")
        if not all(selection._hex(value, 64) for value in ref.values()):
            raise ValueError("invalid launcher release digest")
    return releases


def launch(workspace, policy, policy_sha256, args):
    """Exec the reviewed selected release as the invoking owner, holding the lock."""
    native_guard.reject_injection_environment()
    if not args:
        args = ["--help"]
    with selection._locked(workspace) as (root, fd):
        allowed = _policy(policy, policy_sha256)
        obj, _ = selection._read(fd)
        if obj is None:
            raise ValueError("no selected release")
        ref = obj["active"]
        approved = allowed.get(ref["slot"])
        if not approved or ref["approval_sha256"] != approved["approval_sha256"]:
            raise ValueError("selected release outside independent launcher policy")
        approvals = root / "approvals"
        if not selection._private(approvals.lstat(), True):
            raise ValueError("private approvals directory required")
        approval = approvals / (ref["slot"] + ".json")
        _read_private(approval, 4 * 1024 * 1024)
        selection._verify_slot(root, ref, approval)
        slot = root / "releases" / ref["slot"]
        activation._modes(slot)
        # Fixed smoke verifies catalog at every launch. Expensive by design in
        # this initial development candidate; no cached trust decision.
        activation._probe(root, ref, approved["catalog_sha256"])
        selection._verify_slot(root, ref, approval)
        activation._modes(slot)
        # Keep the cooperating-writer lock across exec until the UCLI process
        # exits. No shell, fallback, or implicit recovery on ordinary CLI error.
        os.set_inheritable(fd, True)
        try:
            os.execv(sys.executable, [sys.executable, "-I", "-B", "-c", BOOT, str(slot), *args])
        finally:
            os.set_inheritable(fd, False)


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) < 4 or args[3] != "--":
        print("usage: managed_launcher WORKSPACE POLICY POLICY_SHA256 -- [UCLI_ARGS]", file=sys.stderr)
        return 2
    try:
        launch(args[0], args[1], args[2], args[4:])
    except runtime_guard.RuntimeObservationRefused:
        print("managed UCLI launcher refused [runtime-observation-refused]; inspect private state", file=sys.stderr)
        return 1
    except runtime_guard.RuntimeFingerprintMismatch:
        print("managed UCLI launcher refused [runtime-fingerprint-mismatch]; inspect private state", file=sys.stderr)
        return 1
    except (OSError, ValueError, RecursionError):
        # Do not echo paths, arguments, credentials, or policy content.
        print("managed UCLI launcher refused; inspect private state", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
