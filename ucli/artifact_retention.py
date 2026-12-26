"""Pure three-file policy for independently verified artifact inventories.

No storage, credentials, discovery, deletion, scheduling or write authority.
Callers must independently qualify receipts and serialize all live operations.
"""
from dataclasses import dataclass
import hashlib
import json
import re

CAP = 3
PLATFORMS = frozenset(("Android", "Linux", "Windows", "MacOS", "iOS", "Web", "Cross-Platform"))


@dataclass(frozen=True)
class Artifact:
    platform: str
    product: str
    name: str
    build: int
    size: int
    sha256: str
    file_id: str
    etag: str
    verified: bool
    rollback_required: bool = False


@dataclass(frozen=True)
class Plan:
    platform: str
    product: str
    inventory_sha256: str
    retained: tuple
    retired: tuple
    incoming: object
    compliant: bool


# One space may stand between words, as in "System Manager".
PRODUCT = re.compile(r"(?=.{1,64}\Z)[A-Za-z0-9][A-Za-z0-9_-]*(?: [A-Za-z0-9_-]+)*")


def _scope(platform, product):
    if not isinstance(platform, str) or platform not in PLATFORMS or not isinstance(product, str) or not PRODUCT.fullmatch(product):
        raise ValueError("unsupported product/platform scope")


def _validate(a, platform, product, staged=False):
    if type(a) is not Artifact or (a.platform, a.product) != (platform, product):
        raise ValueError("artifact scope mismatch")
    if (not isinstance(a.name, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", a.name)
            or type(a.build) is not int or a.build <= 0
            or type(a.size) is not int or a.size <= 0
            or not isinstance(a.sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", a.sha256)
            or a.verified is not True or type(a.rollback_required) is not bool):
        raise ValueError("unqualified artifact receipt")
    if staged:
        if a.file_id != "" or a.etag != "" or a.rollback_required:
            raise ValueError("invalid staged artifact receipt")
    elif any(not isinstance(x, str) or not x or len(x) > 512 or not x.isprintable()
             for x in (a.file_id, a.etag)):
        raise ValueError("missing storage identity")


def _inventory(platform, product, artifacts, complete):
    _scope(platform, product)
    if complete is not True or not isinstance(artifacts, (tuple, list)) or len(artifacts) > 1024:
        raise ValueError("complete bounded recursive inventory required")
    for a in artifacts:
        _validate(a, platform, product)
    for key in (lambda a: a.name.casefold(), lambda a: a.build, lambda a: a.file_id, lambda a: a.sha256):
        if len({key(a) for a in artifacts}) != len(artifacts):
            raise ValueError("ambiguous or duplicate inventory")
    return tuple(sorted(artifacts, key=lambda a: a.build))


def _digest(platform, product, items):
    data = {"platform": platform, "product": product,
            "artifacts": [vars(a) for a in items]}
    return hashlib.sha256(json.dumps(data, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=True).encode("ascii")).hexdigest()


def plan(platform, product, artifacts, *, complete, incoming=None):
    """Return advisory retention plan; never authorizes a mutation.

    A complete recursive inventory includes every file. Unknown/nested/sidecar
    records are refused rather than silently excluded. Verification flags are
    assertions from the trusted caller, not independently established trust.
    A strictly newer, distinct staged delivery is required for publication.
    """
    current = _inventory(platform, product, artifacts, complete)
    ordered = current
    if incoming is not None:
        _validate(incoming, platform, product, staged=True)
        if any(incoming.build <= a.build or incoming.name.casefold() == a.name.casefold()
               or incoming.sha256 == a.sha256 for a in current):
            raise ValueError("incoming artifact not a distinct newer build")
        ordered = current + (incoming,)
    retired = ordered[:-CAP]
    if any(a.rollback_required for a in retired):
        raise ValueError("required rollback would be retired")
    return Plan(platform, product, _digest(platform, product, current),
                ordered[-CAP:], retired, incoming, len(current) <= CAP)


def recheck(expected, artifacts, *, complete):
    """Refuse drift before an operator starts a storage transaction."""
    if type(expected) is not Plan:
        raise ValueError("expected retention plan")
    actual = plan(expected.platform, expected.product, artifacts,
                  complete=complete, incoming=expected.incoming)
    if actual != expected:
        raise ValueError("inventory changed; stop and replan")
    return actual


def verify_final(expected, artifacts, *, complete):
    """Check exact retained storage identities and incoming verified bytes.

    Does not prove safe Trash recovery, storage atomicity, or authorization.
    """
    if type(expected) is not Plan:
        raise ValueError("expected retention plan")
    actual = _inventory(expected.platform, expected.product, artifacts, complete)
    if len(actual) != len(expected.retained) or len(actual) > CAP:
        raise ValueError("unexpected final artifact count")
    for wanted, found in zip(expected.retained, actual):
        if wanted == expected.incoming:
            if (wanted.platform, wanted.product, wanted.name, wanted.build, wanted.size, wanted.sha256) != (
                    found.platform, found.product, found.name, found.build, found.size, found.sha256):
                raise ValueError("incoming readback mismatch")
            if found.file_id in {a.file_id for a in expected.retired + expected.retained if a != expected.incoming}:
                raise ValueError("incoming identity reused")
        elif wanted != found:
            raise ValueError("retained artifact changed")
    return _digest(expected.platform, expected.product, actual)
