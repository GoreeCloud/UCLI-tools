"""FlowEngine: digest-bound offline DAG review, never a workflow executor."""
import hashlib
import hmac
import json
import os
import re
from . import registry
from .files import regular, open_regular
from .manifest import identity, reparse

MAX_BYTES = 65536
MAX_STAGES = 64
MAX_DEPS = 8
STAGE_ID = re.compile(r"[a-z][a-z0-9-]{0,31}")
ALLOWED = frozenset(("ucli.capability.list", "ucli.capability.gaps",
                     "ucli.capability.summary", "ucli.crypto.inventory"))


def _pairs(items):
    result = {}
    for k, v in items:
        if k in result:
            raise ValueError("duplicate JSON key")
        result[k] = v
    return result


def _constant(_):
    raise ValueError("unsupported JSON constant")


def _load(path, expected):
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        raise ValueError("expected exactly 64 hexadecimal digest characters")
    try:
        p, before = regular(path)
        if not 0 < before.st_size <= MAX_BYTES or reparse(before):
            raise ValueError("invalid input")
        with open_regular(p, before) as stream:
            opened = os.fstat(stream.fileno())
            if (not os.path.samestat(before, opened)
                    or opened.st_size != before.st_size or reparse(opened)):
                raise ValueError("changed input")
            raw = stream.read(MAX_BYTES + 1)
            after = os.fstat(stream.fileno())
            final = p.lstat()
            if (len(raw) != opened.st_size or len(raw) > MAX_BYTES
                    or identity(after) != identity(opened) or reparse(after)
                    or identity(final) != identity(before) or reparse(final)
                    or not os.path.samestat(final, after)):
                raise ValueError("changed input")
    except (OSError, ValueError):
        raise ValueError("workflow unavailable, unsafe or oversized") from None
    digest = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(digest, expected.lower()):
        raise ValueError("workflow digest mismatch")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_constant=_constant)
    except (ValueError, RecursionError):
        raise ValueError("invalid workflow JSON") from None
    return data, digest


def _validate(data):
    if (not isinstance(data, dict) or set(data) != {"schema_version", "stages"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or not isinstance(data["stages"], list)
            or not 1 <= len(data["stages"]) <= MAX_STAGES):
        raise ValueError("invalid workflow envelope")
    stages = {}
    allowed = {c.id for c in registry.CAPABILITIES
               if c.id in ALLOWED and c.risk == "public-metadata"
               and len(c.command) == 2 and not c.arguments}
    for row in data["stages"]:
        if not isinstance(row, dict) or set(row) != {"id", "capability", "depends_on"}:
            raise ValueError("invalid stage fields")
        name, cap, deps = row["id"], row["capability"], row["depends_on"]
        if not isinstance(name, str) or not STAGE_ID.fullmatch(name) or name in stages:
            raise ValueError("invalid or duplicate stage ID")
        if not isinstance(cap, str) or cap not in allowed:
            raise ValueError("capability not admitted for workflow review")
        if (not isinstance(deps, list) or len(deps) > MAX_DEPS
                or not all(isinstance(d, str) and STAGE_ID.fullmatch(d) for d in deps)
                or len(set(deps)) != len(deps) or name in deps):
            raise ValueError("invalid stage dependencies")
        stages[name] = (cap, set(deps))
    if any(not deps <= stages.keys() for _, deps in stages.values()):
        raise ValueError("unknown stage dependency")
    pending = set(stages)
    waves = []
    while pending:
        ready = sorted(name for name in pending if not stages[name][1] & pending)
        if not ready:
            raise ValueError("workflow contains a dependency cycle")
        waves.append(ready)
        pending.difference_update(ready)
    return stages, waves


def review(path, expected_sha256):
    data, digest = _load(path, expected_sha256)
    stages, waves = _validate(data)
    return {"schema_version": 1, "kind": "offline-workflow-review",
            "ok": True, "status": "structurally-valid",
            "input_sha256": digest, "stage_count": len(stages),
            "dependency_count": sum(len(deps) for _, deps in stages.values()),
            "dependency_waves": waves,
            "capabilities": sorted({cap for cap, _ in stages.values()}),
            "execution_supported": False, "execution_authorized": False,
            "remote_execution_allowed": False, "stages_executed": 0}
