"""Read-only, bounded observation after a reviewed copy interruption."""
import hashlib
import hmac
import os
import re
import stat
from . import files, safeexec, safeexec_apply

_fingerprint = safeexec_apply._fingerprint
_stages = safeexec_apply._stages


def _optional(fd, name):
    try:
        return safeexec_apply._stat(fd, name)
    except FileNotFoundError:
        return None


def _read(fd, name, private=False):
    before = safeexec_apply._stat(fd, name)
    if (not stat.S_ISREG(before.st_mode) or before.st_size > files.BYTE_LIMIT
            or (private and (before.st_uid != os.geteuid()
                             or stat.S_IMODE(before.st_mode) != 0o600
                             or before.st_nlink not in (1, 2)))):
        raise ValueError("unsafe observation entry")
    handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        if _fingerprint(os.fstat(handle)) != _fingerprint(before):
            raise ValueError("entry changed")
        digest = hashlib.sha256()
        count = 0
        while chunk := os.read(handle, min(65536, files.BYTE_LIMIT-count+1)):
            count += len(chunk)
            if count > before.st_size or count > files.BYTE_LIMIT:
                raise ValueError("entry grew")
            digest.update(chunk)
        if (count != before.st_size or _fingerprint(os.fstat(handle)) != _fingerprint(before)
                or _fingerprint(safeexec_apply._stat(fd, name)) != _fingerprint(before)):
            raise ValueError("entry changed")
        return before, {"bytes": count, "sha256": digest.hexdigest()}
    finally:
        os.close(handle)



def observe(source, destination, expected_plan_sha256):
    src, dst = safeexec_apply._review_arguments(source, destination, expected_plan_sha256)
    result = {"schema_version": 1, "kind": "safeexec-interruption-observation",
              "ok": False, "status": "indeterminate", "plan_matched": False,
              "destination_matches": False, "staging_entries": None,
              "linked_stage_observed": False, "writes_performed": False,
              "durability_confirmed": False, "execution_provenance_verified": False,
              "retry_authorized": False, "repair_authorized": False,
              "production_authorized": False, "remote_execution_allowed": False}
    fd = None
    try:
        fd = safeexec_apply._workspace(src.parent)
        if not safeexec_apply._lock_workspace(fd, exclusive=False):
            return dict(result, status="workspace-busy")
        parent = os.fstat(fd)
        before, evidence = _read(fd, src.name)
        # Reconstruct the original advisory digest; this does not assert
        # that destination absence is currently observed or ever occurred.
        plan = safeexec._bound_plan(src, dst, before, parent, evidence)
        if not hmac.compare_digest(plan["plan_sha256"], expected_plan_sha256.lower()):
            return dict(result, status="plan-changed")
        stages = _stages(fd)
        dest = _optional(fd, dst.name)
        matches = False
        linked = False
        if dest is not None:
            dest, copied = _read(fd, dst.name, private=True)
            if os.path.samestat(before, dest):
                raise ValueError("destination aliases source")
            matches = copied == evidence
            aliases = [v for v in stages.values() if v[:2] == safeexec._identity(dest)[:2]]
            linked = len(aliases) == 1 and dest.st_nlink == 2
            if (dest.st_nlink != 1 and not linked) or (aliases and not linked):
                raise ValueError("unaccounted destination links")
        again = _optional(fd, dst.name)
        if ((dest is None) != (again is None)
                or (dest is not None and _fingerprint(dest) != _fingerprint(again))
                or _stages(fd) != stages
                or _fingerprint(safeexec_apply._stat(fd, src.name)) != _fingerprint(before)
                or safeexec._identity(os.fstat(fd)) != safeexec._identity(parent)
                or safeexec._identity(safeexec._no_links(src.parent)) != safeexec._identity(parent)):
            raise ValueError("workspace observation changed")
        status = ("destination-conflict" if dest is not None and not matches else
                  "destination-matches-with-staging" if matches and stages else
                  "destination-matches" if matches else
                  "destination-absent-with-staging" if stages else "destination-absent")
        result.update(ok=status == "destination-matches", status=status,
                      plan_matched=True, destination_matches=matches,
                      staging_entries=len(stages), linked_stage_observed=linked)
        if result["ok"]:
            result["continuity_witness_sha256"] = safeexec_apply._continuity_digest(
                plan["plan_sha256"], before, dest, parent)
        return result
    except (OSError, ValueError):
        return result
    finally:
        if fd is not None:
            os.close(fd)

def witness(source, destination, expected_plan_sha256, expected_witness_sha256):
    """Compare independently retained local copy evidence without mutation."""
    if not isinstance(expected_witness_sha256, str) or not re.fullmatch(
            r"[0-9a-fA-F]{64}", expected_witness_sha256):
        raise ValueError("expected exactly 64 hexadecimal witness digest characters")
    observed = observe(source, destination, expected_plan_sha256)
    matched = observed["ok"] and hmac.compare_digest(
        observed["continuity_witness_sha256"], expected_witness_sha256.lower())
    return {"schema_version": 1, "kind": "safeexec-continuity-witness",
            "ok": matched,
            "status": ("witness-matches" if matched else
                       "witness-changed" if observed["ok"] else observed["status"]),
            "observation_status": observed["status"],
            "content_matches": observed["destination_matches"],
            "plan_matched": observed["plan_matched"],
            "witness_matched": matched,
            "writes_performed": False, "durability_confirmed": False,
            "execution_provenance_verified": False,
            "signer_authenticated": False, "retry_authorized": False,
            "repair_authorized": False, "production_authorized": False,
            "remote_execution_allowed": False}
