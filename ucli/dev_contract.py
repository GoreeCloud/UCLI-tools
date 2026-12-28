"""Read-only compatibility review of a digest-bound Dev Tools discovery envelope.

This is metadata, not an execution manifest, provenance check or authorization.
"""
import json

from . import gap_review

OWNER = "GoreeCloud/dev-tools"
TOOLS = (
    ("json.validate", "json-validity"),
    ("text.inspect", "text-counts"),
    ("url.component.encode", "text"),
    ("url.component.decode", "text"),
)


def expected_contract():
    return {
        "schema_version": 1, "owner": OWNER, "contract_version": 1,
        "input_utf8_bytes_max": 65536, "result_json_utf8_bytes_max": 262144,
        "cancellation": "pre-start-only", "execution": "trusted-local-in-process",
        "remote_execution_allowed": False, "production_authorized": False,
        "tools": [{"id": name, "input": "well-formed-unicode-string", "result": result}
                  for name, result in TOOLS],
    }


def review(path, expected_sha256):
    receipt = {
        "schema_version": 1, "kind": "dev-tools-static-contract-review",
        "owner": OWNER, "ok": False, "status": "refused",
        "compatible_tools": 0, "source_provenance_verified": False,
        "installed_state_assessed": False, "runtime_execution_verified": False,
        "remote_execution_allowed": False, "production_authorized": False,
    }
    try:
        model = gap_review._read(path, expected_sha256)
        # Canonical JSON comparison, not Python equality (True == 1).
        # Refuse extra fields, changed types/limits and unreviewed tools.
        actual = json.dumps(model, sort_keys=True, ensure_ascii=True, allow_nan=False)
        wanted = json.dumps(expected_contract(), sort_keys=True, ensure_ascii=True)
        if actual != wanted:
            return receipt
    except (OSError, ValueError, TypeError, RecursionError):
        return receipt
    receipt.update(ok=True, status="compatible", compatible_tools=len(TOOLS))
    return receipt
