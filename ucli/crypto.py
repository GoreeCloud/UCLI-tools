"""Bounded offline cryptographic reference classification; never a security verdict."""
import ssl

SCHEMA_VERSION = 1
# Explicit protocol/algorithm identifiers, not a generic crypto parser.
# These categories describe the algorithm role, never a deployed implementation.
_ROWS = (
    ("key-establishment", "rsa-2048", "classical-public-key", "quantum-vulnerable"),
    ("key-establishment", "rsa-4096", "classical-public-key", "quantum-vulnerable"),
    ("key-establishment", "x25519", "classical-public-key", "quantum-vulnerable"),
    ("key-establishment", "ecdh-p256", "classical-public-key", "quantum-vulnerable"),
    ("key-establishment", "ml-kem-512", "post-quantum-standard", "post-quantum-design"),
    ("key-establishment", "ml-kem-768", "post-quantum-standard", "post-quantum-design"),
    ("key-establishment", "ml-kem-1024", "post-quantum-standard", "post-quantum-design"),
    ("key-establishment", "x25519mlkem768", "hybrid-key-establishment", "post-quantum-component"),
    ("key-establishment", "mlkem768x25519-sha256", "hybrid-key-establishment", "post-quantum-component"),
    ("key-establishment", "sntrup761x25519-sha512", "hybrid-key-establishment", "post-quantum-component"),
    ("key-establishment", "sntrup761x25519-sha512@openssh.com", "hybrid-key-establishment", "post-quantum-component"),
    ("signature", "rsa-2048", "classical-public-key", "quantum-vulnerable"),
    ("signature", "rsa-4096", "classical-public-key", "quantum-vulnerable"),
    ("signature", "ssh-ed25519", "classical-public-key", "quantum-vulnerable"),
    ("signature", "ed25519", "classical-public-key", "quantum-vulnerable"),
    ("signature", "ecdsa-p256", "classical-public-key", "quantum-vulnerable"),
    ("signature", "ecdsa_secp256r1_sha256", "classical-public-key", "quantum-vulnerable"),
    ("signature", "ml-dsa-44", "post-quantum-standard", "post-quantum-design"),
    ("signature", "ml-dsa-65", "post-quantum-standard", "post-quantum-design"),
    ("signature", "ml-dsa-87", "post-quantum-standard", "post-quantum-design"),
    ("signature", "slh-dsa", "post-quantum-standard-family", "post-quantum-design"),
    ("symmetric-encryption", "aes-128-gcm", "symmetric", "symmetric-not-public-key"),
    ("symmetric-encryption", "aes-256-gcm", "symmetric", "symmetric-not-public-key"),
    ("symmetric-encryption", "chacha20-poly1305", "symmetric", "symmetric-not-public-key"),
    ("symmetric-encryption", "chacha20-poly1305@openssh.com", "symmetric", "symmetric-not-public-key"),
    ("symmetric-encryption", "tls_aes_128_gcm_sha256", "symmetric", "symmetric-not-public-key"),
    ("symmetric-encryption", "tls_aes_256_gcm_sha384", "symmetric", "symmetric-not-public-key"),
    ("symmetric-encryption", "tls_chacha20_poly1305_sha256", "symmetric", "symmetric-not-public-key"),
    ("key-derivation", "argon2id", "key-derivation", "parameters-required"),
    ("key-derivation", "scrypt", "key-derivation", "parameters-required"),
    ("key-derivation", "hkdf-sha256", "key-derivation", "parameters-required"),
    ("key-derivation", "pbkdf2-hmac-sha256", "key-derivation", "parameters-required"),
    ("hash", "sha-256", "hash", "parameters-required"),
    ("hash", "sha-384", "hash", "parameters-required"),
    ("hash", "sha-512", "hash", "parameters-required"),
)
_PURPOSES = frozenset(row[0] for row in _ROWS)
_INDEX = {(r[0], r[1]): r for r in _ROWS}


def _row(r):
    return dict(zip(("purpose", "algorithm", "category", "quantum_outlook"), r))


def _token(value):
    # Do not return unknown user input in output or diagnostics.
    if not isinstance(value, str) or not 1 <= len(value) <= 64 or not value.isascii():
        raise ValueError("invalid non-secret algorithm reference")
    if not all(c.isalnum() or c in "-_@." for c in value):
        raise ValueError("invalid non-secret algorithm reference")
    return value.lower()


def _base(kind):
    return {"schema_version": SCHEMA_VERSION, "kind": kind,
            "live_negotiation_verified": False, "deployment_compliance_assessed": False}


def inventory():
    """Static reference inventory, not a host or service scan."""
    return {**_base("static-algorithm-reference"),
            "algorithms": [_row(r) for r in sorted(_ROWS)]}


def classify(purpose, algorithm):
    """Classify one non-secret identifier in its declared role."""
    purpose, algorithm = _token(purpose), _token(algorithm)
    if purpose not in _PURPOSES:
        raise ValueError("unknown algorithm purpose")
    r = _INDEX.get((purpose, algorithm))
    return {**_base("offline-reference-classification"), "purpose": purpose,
            "recognized": r is not None,
            "classification": _row(r) if r else None}


def runtime():
    """Report only Python's local TLS library metadata, not algorithm support."""
    return {**_base("python-tls-runtime-metadata"),
            "library": ssl.OPENSSL_VERSION,
            "tls13_api_available": bool(ssl.HAS_TLSv1_3),
            "pq_algorithm_support": "not-assessed",
            "native_ssh_support": "not-assessed",
            "service_configuration": "not-assessed"}
