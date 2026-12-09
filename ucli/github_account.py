"""Synthetic GitHub identity contract; no provider transport or token handling.

Reuse the bounded native gh runner in draft #33 after reconciliation and
independent acceptance. This module does not call that runner or claim a real
provider session, target authorization, token scope or OS-user isolation.
"""
import json

from . import accounts, gap_review

IDENTITY_URL = "https://api.github.com/user"
MAX_RESPONSE = 64 * 1024


def exercise(path, expected_sha256, owner, alias, bind_fixture):
    """Resolve an explicit identity-read route and compare immutable user IDs."""
    position, row = accounts._resolve(path, expected_sha256, owner, alias,
                                      "github", "identity-read")
    try:
        get = bind_fixture(row["credential_slot"])
        if not callable(get):
            raise ValueError()
        raw = get(IDENTITY_URL)
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_RESPONSE:
            raise ValueError()
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=gap_review._pairs,
                            parse_constant=gap_review._constant)
        if (not isinstance(result, dict) or type(result.get("id")) is not int
                or not 1 <= result["id"] < 10**20
                or str(result["id"]) != row["principal_id"]):
            raise ValueError()
    except Exception:
        raise ValueError("GitHub synthetic identity exchange refused") from None
    return dict(accounts._base(expected_sha256),
                kind="synthetic-github-identity-exchange",
                profile_position=position, provider="github",
                operation="identity-read", fixture_binding_matched=True,
                target_verified=False, synthetic_only=True)
