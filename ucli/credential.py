"""Deterministic local credential labels; not a secret detector or vault client."""
import re

PURPOSES = {
    "password": "Password",
    "administrator-password": "Administrator Password",
    "app-password": "App Password",
    "passphrase": "Passphrase",
    "repository-passphrase": "Repository Passphrase",
    "api-token": "API Token",
    "client-secret": "Client Secret",
    "ssh-key": "SSH Key",
    "encryption-key": "Encryption Key",
    "signing-key": "Signing Key",
    "recovery-key": "Recovery Key",
    "recovery-code": "Recovery Code",
    "recovery-passphrase": "Recovery Passphrase",
    "vault-unlock-password": "Vault Unlock Password",
    "other": "Security Credential",
}
RECOVERY = frozenset(("recovery-key", "recovery-code", "recovery-passphrase", "vault-unlock-password"))
_LABEL = re.compile(r"[A-Za-z0-9]+(?:[ ._-][A-Za-z0-9]+)*")

def _label(value):
    # Shape and length validation only: cannot distinguish a secret from a label.
    if not isinstance(value, str) or not 1 <= len(value) <= 64 or not _LABEL.fullmatch(value):
        raise ValueError("invalid non-secret label: use 1-64 ASCII letters, digits and single spaces, dots, underscores or hyphens")
    return value

def recommend(service, purpose, scope):
    """Recommend a name from explicitly non-secret metadata; never read or save credentials."""
    service = _label(service)
    if not isinstance(purpose, str) or purpose not in PURPOSES:
        raise ValueError("unknown purpose code; see credential naming documentation")
    scope = None if scope == "-" else _label(scope)
    if purpose == "other" and scope is None:
        raise ValueError("other credentials require a descriptive non-secret scope")
    name = " — ".join([service, PURPOSES[purpose]] + ([scope] if scope else []))
    return {
        "schema_version": 1,
        "recommended_entry_name": name,
        "purpose_code": purpose,
        "independent_recovery_review_required": purpose in RECOVERY,
        "guidance": [
            "Use an existing verified entry when updating a credential.",
            "Enter secret values privately in an approved vault or protected interface.",
            "Keep vault-unlock and disaster-recovery credentials independently accessible.",
            "This validates label shape only, not whether input is sensitive.",
        ],
        "vault_accessed": False,
        "credential_created": False,
    }
