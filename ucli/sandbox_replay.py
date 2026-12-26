"""Replay: digest-only guarded native pipeline continuity, never authorization.

Receipts are unsigned observations. Independently review and pin both inputs.
A replay is an explicit local execution, not a dry-run or an unattended retry.
"""
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import time

from . import sandbox_lab as lab, resource_guard as guard

PROFILE = "resourceguard-v1"
KIND = "sandbox-guarded-pipeline-record"
DOMAIN = b"ucli-sandbox-replay-witness-v1\n"


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _witness_digest(witness):
    return _sha(DOMAIN + json.dumps(witness, sort_keys=True, separators=(",", ":"),
                                  ensure_ascii=True, allow_nan=False).encode("ascii"))


def _receipt(kind, status, **fields):
    return lab.receipt(kind, status, signature_verified=False,
                       provenance_verified=False, authorization_granted=False,
                       environment_fully_pinned=False, **fields)


def _observe(data, stages, plan_sha256):
    observed = []
    deadline = time.monotonic() + lab.DEADLINE
    for stage in stages:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "timeout", None, len(observed)
        status, data = guard._run(data, stage=stage, timeout=remaining)
        if status != "complete":
            return status, None, len(observed)
        if time.monotonic() >= deadline:
            return "timeout", None, len(observed)
        observed.append({"operation": stage, "output_sha256": _sha(data),
                         "output_bytes": len(data)})
    return "complete", {"schema_version": 1, "resource_profile": PROFILE,
                        "plan_sha256": plan_sha256, "stages": observed}, len(observed)


def record(path, expected_sha256):
    try:
        data, stages = lab._load_plan(path, expected_sha256)
        status, witness, completed = _observe(data, stages, expected_sha256)
        if status != "complete":
            return _receipt(KIND, status, stages_completed=completed)
        return _receipt(KIND, status, stages_completed=completed,
                        witness=witness, witness_sha256=_witness_digest(witness))
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return _receipt(KIND, "unavailable-or-refused")


def _is_sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _load_witness(path, expected):
    if sys.platform != "linux" or os.getuid() == 0:
        raise ValueError("non-root Linux required")
    raw = lab._private_bytes(path, expected)
    model = json.loads(raw, object_pairs_hook=lab._unique_pairs)
    if not isinstance(model, dict):
        raise ValueError("invalid receipt")
    witness = model.get("witness")
    if (not isinstance(witness, dict)
            or set(witness) != {"schema_version", "resource_profile", "plan_sha256", "stages"}
            or type(witness["schema_version"]) is not int or witness["schema_version"] != 1
            or witness["resource_profile"] != PROFILE or not _is_sha(witness["plan_sha256"])
            or not isinstance(witness["stages"], list) or not 1 <= len(witness["stages"]) <= 8):
        raise ValueError("invalid witness")
    for stage in witness["stages"]:
        if (not isinstance(stage, dict) or set(stage) != {"operation","output_sha256","output_bytes"}
                or not isinstance(stage["operation"], str) or stage["operation"] not in lab.OPERATIONS
                or not _is_sha(stage["output_sha256"])
                or type(stage["output_bytes"]) is not int or not 0 <= stage["output_bytes"] < lab.MAX_OUTPUT):
            raise ValueError("invalid witness stage")
    digest = _witness_digest(witness)
    # Exact canonical schema, including the explicit non-authority fields.
    expected_model = _receipt(KIND, "complete", stages_completed=len(witness["stages"]),
                              witness=witness, witness_sha256=digest)
    # JSON bool/int equality is ambiguous; canonical bytes distinguish them.
    if json.dumps(model,sort_keys=True,separators=(",",":"),allow_nan=False) != json.dumps(expected_model,sort_keys=True,separators=(",",":"),allow_nan=False):
        raise ValueError("receipt schema or witness digest mismatch")
    return witness, digest


def replay(path, expected_sha256, receipt_path, expected_receipt_sha256):
    kind = "sandbox-guarded-pipeline-replay"
    try:
        prior, prior_digest = _load_witness(receipt_path, expected_receipt_sha256)
        data, stages = lab._load_plan(path, expected_sha256)
        if (not hmac.compare_digest(prior["plan_sha256"], expected_sha256)
                or tuple(s["operation"] for s in prior["stages"]) != stages):
            return _receipt(kind, "plan-mismatch", executed=False)
        status, observed, completed = _observe(data, stages, expected_sha256)
        if status != "complete":
            return _receipt(kind, status, stages_completed=completed)
        digest = _witness_digest(observed)
        if not hmac.compare_digest(prior_digest, digest):
            mismatch = [i+1 for i, (a,b) in enumerate(zip(prior["stages"],observed["stages"])) if a != b]
            return _receipt(kind, "witness-mismatch", stages_completed=completed,
                            matching=False, mismatched_stages=mismatch)
        return _receipt(kind, "complete", stages_completed=completed, matching=True,
                        witness_sha256=digest)
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return _receipt(kind, "unavailable-or-refused")
