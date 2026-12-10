"""Offline account routing. No credentials, provider requests or authorization."""
import re

from . import gap_review

MAX_PROFILES = 64
LABEL = re.compile(r"[a-z][a-z0-9-]{0,31}")
GH_ID = re.compile(r"[1-9][0-9]{0,19}")
CF_ID = re.compile(r"[0-9a-f]{32}")
OPERATIONS = {
    "github": ("identity-read", "repositories-read"),
    "cloudflare": ("account-read", "pages-read"),
}
FIELDS = {"owner", "alias", "provider", "principal_id", "target_id",
          "credential_slot", "operations"}


def _match(pattern, value):
    return isinstance(value, str) and bool(pattern.fullmatch(value))


def _profiles(model):
    if (not isinstance(model, dict) or set(model) != {"schema_version", "profiles"}
            or type(model["schema_version"]) is not int or model["schema_version"] != 1
            or not isinstance(model["profiles"], list)
            or not 1 <= len(model["profiles"]) <= MAX_PROFILES):
        raise ValueError("invalid account profile envelope")
    routes, slots, cloudflare_tokens = set(), set(), set()
    for row in model["profiles"]:
        if not isinstance(row, dict) or set(row) != FIELDS:
            raise ValueError("invalid account profile fields")
        if not all(_match(LABEL, row[k]) for k in ("owner", "alias", "credential_slot")):
            raise ValueError("invalid profile label")
        provider = row["provider"]
        if not isinstance(provider, str) or provider not in OPERATIONS:
            raise ValueError("unsupported provider")
        pattern = GH_ID if provider == "github" else CF_ID
        if not all(_match(pattern, row[k]) for k in ("principal_id", "target_id")):
            raise ValueError("invalid provider identity metadata")
        ops = row["operations"]
        if (not isinstance(ops, list) or not 1 <= len(ops) <= len(OPERATIONS[provider])
                or not all(isinstance(op, str) and op in OPERATIONS[provider] for op in ops)
                or len(set(ops)) != len(ops)):
            raise ValueError("invalid operation allowlist")
        key = (row["owner"], row["alias"])
        if key in routes or row["credential_slot"] in slots:
            raise ValueError("duplicate profile route or credential slot")
        if provider == "cloudflare":
            if row["principal_id"] in cloudflare_tokens:
                raise ValueError("duplicate Cloudflare account-token identity")
            cloudflare_tokens.add(row["principal_id"])
        routes.add(key)
        slots.add(row["credential_slot"])
    return model["profiles"]


def _base(digest):
    return {"schema_version": 1, "manifest_sha256": digest,
            "provider_authenticated": False, "credential_accessed": False,
            "authorization_verified": False, "remote_execution_allowed": False,
            "production_authorized": False}


def list_profiles(path, expected_sha256):
    rows = _profiles(gap_review._read(path, expected_sha256))
    counts = {provider: sum(row["provider"] == provider for row in rows)
              for provider in OPERATIONS}
    return dict(_base(expected_sha256), kind="local-account-profile-inventory",
                profile_count=len(rows), owner_count=len({row["owner"] for row in rows}),
                provider_counts=counts)


def _resolve(path, expected_sha256, owner, alias, provider, operation):
    """Internal exact route resolution. Never expose the selected row to stdout."""
    rows = _profiles(gap_review._read(path, expected_sha256))
    if (not _match(LABEL, owner) or not _match(LABEL, alias)
            or not isinstance(provider, str) or provider not in OPERATIONS
            or not isinstance(operation, str) or operation not in OPERATIONS[provider]):
        raise ValueError("invalid account route selector")
    for index, row in enumerate(rows, 1):
        if row["owner"] == owner and row["alias"] == alias:
            if row["provider"] != provider or operation not in row["operations"]:
                raise ValueError("account route not permitted")
            return index, row
    raise ValueError("account route not found")


def plan(path, expected_sha256, owner, alias, provider, operation):
    """Resolve exactly one pinned row. Never access a credential or run a command."""
    index, _ = _resolve(path, expected_sha256, owner, alias, provider, operation)
    return dict(_base(expected_sha256), kind="local-account-route-plan",
                profile_position=index, provider=provider, operation=operation)
