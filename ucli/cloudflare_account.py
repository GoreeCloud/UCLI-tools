"""Cloudflare account-token routing protocol: synthetic transport qualification only.

No concrete transport, secret retrieval, CLI registration or production access.
A future independently reviewed transport must bind one credential to the entire
exchange, use fixed HTTPS origin, reject redirects and bound time and body size.
"""
import json
from datetime import datetime, timezone

from . import accounts, gap_review

MAX_RESPONSE = 4 * 1024 * 1024
ORIGIN = "https://api.cloudflare.com/client/v4"


def _request(get, url):
    try:
        raw = get(url)
        if type(raw) is not bytes or not 0 < len(raw) <= MAX_RESPONSE:
            raise ValueError("invalid response")
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=gap_review._pairs,
                          parse_constant=gap_review._constant)
        if (not isinstance(data, dict) or data.get("success") is not True
                or data.get("errors") != [] or "result" not in data):
            raise ValueError("provider refused")
        return data
    except Exception:
        # Transport exceptions and provider messages can contain sensitive data.
        raise ValueError("Cloudflare exchange refused or unavailable") from None


def _time(value):
    if not isinstance(value, str) or len(value) > 40:
        raise ValueError("invalid token validity window")
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if t.tzinfo is None:
            raise ValueError()
        return t.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("invalid token validity window") from None


def _check_token(result, expected_id):
    if (not isinstance(result, dict) or result.get("id") != expected_id
            or result.get("status") != "active"):
        raise ValueError("Cloudflare account-token binding mismatch")
    now = datetime.now(timezone.utc)
    if ("not_before" in result and _time(result["not_before"]) > now
            or "expires_on" in result and _time(result["expires_on"]) <= now):
        raise ValueError("Cloudflare token outside validity window")


def _page_count(data):
    rows, info = data.get("result"), data.get("result_info")
    if (not isinstance(rows, list) or len(rows) > 10
            or not all(isinstance(row, dict) for row in rows)
            or not isinstance(info, dict)
            or type(info.get("page")) is not int or info["page"] != 1
            or type(info.get("per_page")) is not int or info["per_page"] != 10
            or type(info.get("count")) is not int or info["count"] != len(rows)):
        raise ValueError("invalid Cloudflare Pages response")
    return len(rows)


def exercise(path, expected_sha256, owner, alias, bind_fixture):
    """Exercise two fixed GET requests with one synthetic bound callback.

    The injected fixture is trusted test code, not an authorization boundary.
    No live provider, credential or OS-user claims follow from this exercise.
    """
    position, row = accounts._resolve(path, expected_sha256, owner, alias,
                                      "cloudflare", "pages-read")
    prefix = ORIGIN + "/accounts/" + row["target_id"]
    try:
        get = bind_fixture(row["credential_slot"])
        if not callable(get):
            raise ValueError()
    except Exception:
        raise ValueError("synthetic transport binding failed") from None
    _check_token(_request(get, prefix + "/tokens/verify")["result"],
                 row["principal_id"])
    count = _page_count(_request(get, prefix + "/pages/projects?page=1&per_page=10"))
    return dict(accounts._base(expected_sha256),
                kind="synthetic-cloudflare-account-exchange",
                profile_position=position, provider="cloudflare",
                operation="pages-read", fixture_binding_matched=True,
                sample_count=count, synthetic_only=True)
