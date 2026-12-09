"""Compare digest-bound owner-local reference observations; no provider access."""
from datetime import datetime, timezone
import re

from . import gap_review

MAX_REFS = 64
MAX_AGE_SECONDS = 86400
OUTCOMES = ("found", "denied", "unavailable", "not-found", "ambiguous")
REPO = re.compile(r"GoreeCloud/[A-Za-z0-9_.-]{1,100}")
SHA40 = re.compile(r"[0-9a-f]{40}")
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
PROJECT = re.compile(r"[A-Z][A-Z0-9_]{0,31}")
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
IDENTITY_FIELDS = {
    "github-issue": {"kind", "repository", "number"},
    "github-pr": {"kind", "repository", "number"},
    "github-commit": {"kind", "repository", "sha"},
    "vikunja-task": {"kind", "task_id", "project_id"},
    "plane-item": {"kind", "project_identifier", "project_id", "sequence_id", "item_id"},
}


def _matches(pattern, value):
    return isinstance(value, str) and bool(pattern.fullmatch(value))


def _positive(value):
    return type(value) is int and 0 < value < 10**12


def _repo(value):
    return _matches(REPO, value) and value.split("/")[1] not in (".", "..")


def _identity(value):
    if not isinstance(value, dict) or not isinstance(value.get("kind"), str):
        return False
    kind = value["kind"]
    if kind not in IDENTITY_FIELDS or set(value) != IDENTITY_FIELDS[kind]:
        return False
    if kind in ("github-issue", "github-pr"):
        return _repo(value["repository"]) and _positive(value["number"])
    if kind == "github-commit":
        return _repo(value["repository"]) and _matches(SHA40, value["sha"])
    if kind == "vikunja-task":
        return _positive(value["task_id"]) and _positive(value["project_id"])
    return (_matches(PROJECT, value["project_identifier"]) and _positive(value["sequence_id"])
            and _matches(UUID, value["project_id"]) and _matches(UUID, value["item_id"])
            and value["project_id"] != value["item_id"])


def _reference(identity):
    kind = identity["kind"]
    if kind in ("github-issue", "github-pr"):
        return "github:{}#{}".format(identity["repository"], identity["number"])
    if kind == "github-commit":
        return "commit:{}@{}".format(identity["repository"], identity["sha"])
    if kind == "vikunja-task":
        return "vikunja:{}".format(identity["task_id"])
    return "plane:{}-{}".format(identity["project_identifier"], identity["sequence_id"])


def _timestamp(value):
    if not _matches(TIMESTAMP, value):
        raise ValueError("invalid observation timestamp")
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        raise ValueError("invalid observation timestamp") from None


def _envelope(model, keys):
    return (isinstance(model, dict) and set(model) == keys
            and type(model.get("schema_version")) is int and model["schema_version"] == 1)


def _reference_set(model):
    if not gap_review.review_model(model)["ok"]:
        raise ValueError("gap snapshot has unresolved structural findings")
    refs = {}
    for row in model["gaps"]:
        for ref in row["work_refs"]:
            key = ref.casefold()
            if key in refs and refs[key] != ref:
                raise ValueError("ambiguous reference spelling")
            refs[key] = ref
    if not 1 <= len(refs) <= MAX_REFS:
        raise ValueError("reference count outside 1 to 64")
    return set(refs.values())


def _scope(model, refs, digest):
    if (not _envelope(model, {"schema_version", "gap_sha256", "entries"})
            or model["gap_sha256"] != digest or not isinstance(model["entries"], list)
            or len(model["entries"]) != len(refs)):
        raise ValueError("invalid scope envelope or gap binding")
    expected = {}
    for entry in model["entries"]:
        if (not isinstance(entry, dict) or set(entry) != {"reference", "identity"}
                or not _matches(gap_review.WORK_REF, entry["reference"])
                or entry["reference"] not in refs or entry["reference"] in expected
                or not _identity(entry["identity"])
                or _reference(entry["identity"]) != entry["reference"]):
            raise ValueError("invalid, duplicate or out-of-scope identity")
        expected[entry["reference"]] = entry["identity"]
    if set(expected) != refs:
        raise ValueError("scope coverage mismatch")
    return expected


def _receipts(model, expected, gap_sha, scope_sha):
    if (not _envelope(model, {"schema_version", "gap_sha256", "scope_sha256", "observations"})
            or model["gap_sha256"] != gap_sha or model["scope_sha256"] != scope_sha
            or not isinstance(model["observations"], list) or len(model["observations"]) > len(expected)):
        raise ValueError("invalid receipt envelope or digest binding")
    observed = {}
    for row in model["observations"]:
        if (not isinstance(row, dict) or set(row) != {"reference", "outcome", "identity", "observed_at"}
                or not _matches(gap_review.WORK_REF, row["reference"])
                or row["reference"] not in expected or row["reference"] in observed
                or row["outcome"] not in OUTCOMES
                or (row["outcome"] == "found" and not _identity(row["identity"]))
                or (row["outcome"] != "found" and row["identity"] is not None)):
            raise ValueError("invalid, duplicate or out-of-scope observation")
        observed[row["reference"]] = (row["outcome"], row["identity"], _timestamp(row["observed_at"]))
    return observed


def review(gap_path, gap_sha256, scope_path, scope_sha256, receipt_path, receipt_sha256):
    """Check correspondence and freshness only; authenticity remains external."""
    gap = gap_review._read(gap_path, gap_sha256)
    refs = _reference_set(gap)
    expected = _scope(gap_review._read(scope_path, scope_sha256), refs, gap_sha256)
    observed = _receipts(gap_review._read(receipt_path, receipt_sha256), expected,
                         gap_sha256, scope_sha256)
    now = datetime.now(timezone.utc)
    counts = dict.fromkeys(("identity-match", "identity-mismatch", "missing-observation",
                            "stale-observation", "future-observation", "reported-denied",
                            "reported-unavailable", "reported-not-found", "reported-ambiguous"), 0)
    findings = []
    # Stable sorted reference positions are private local metadata only.
    for number, ref in enumerate(sorted(expected), 1):
        if ref not in observed:
            code = "missing-observation"
        else:
            outcome, identity, timestamp = observed[ref]
            age = (now - timestamp).total_seconds()
            if age < 0:
                code = "future-observation"
            elif age > MAX_AGE_SECONDS:
                code = "stale-observation"
            elif outcome != "found":
                code = "reported-" + outcome
            elif identity != expected[ref]:
                code = "identity-mismatch"
            else:
                code = "identity-match"
        counts[code] += 1
        if code != "identity-match":
            findings.append({"reference_position": number, "code": code})
    return {"schema_version": 1, "kind": "local-reference-evidence-review",
            "ok": not findings, "reference_count": len(expected),
            "observation_count": len(observed), "counts": counts, "findings": findings,
            "provider_authenticated": False, "claims_verified": False,
            "remote_execution_allowed": False, "production_authorized": False}
