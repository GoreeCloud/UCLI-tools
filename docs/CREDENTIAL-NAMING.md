# Credential name recommendations

Development-only, local computation. This utility formats descriptive names for an approved password manager; it never accesses a vault, checks existing entries, generates secrets, or writes credentials. Use an existing verified entry when updating; the user must verify uniqueness and storage.

## Usage

    python3 -B -m ucli credential name "Example Service" api-token "Read Only"

The three positional arguments are a non-secret service/system label, a purpose code, and a non-secret scope label (or a single hyphen to omit scope). Labels are bounded to 64 ASCII characters: alphanumeric groups separated by single spaces, dots, underscores or hyphens. This deliberately conservative first version does not support all languages or existing vault title styles. Never supply actual credentials, account identifiers, confidential system labels, private URLs, or secret values. Shell history, argv, terminal output and logs may expose inputs. Validation checks syntax only and cannot detect secrets. Invalid values produce a generic validation error for recognized command arguments, but argparse may echo malformed command syntax; do not enter secrets anywhere on the command line.

Purpose codes: password, administrator-password, app-password, passphrase, repository-passphrase, api-token, client-secret, ssh-key, encryption-key, signing-key, recovery-key, recovery-code, recovery-passphrase, vault-unlock-password, other (requires scope).

The result is versioned JSON with a recommended name, purpose code, an independent-recovery review flag, safety guidance and explicit false vault-access/creation fields. Exit 0 for a recommendation, 1 for validation failures; invalid command syntax follows normal argparse handling. No credential creation, sharing, rotation or retrieval is authorized.

Recovery or vault-unlock credentials may require a protected independent recovery record with the same descriptive name; the vault must never be the only copy when access to the vault depends on that credential. The flag is conservative guidance, not a recovery assurance or an exhaustive assessment.

## Mesh acceptance boundary

Capability ID: `ucli.credential.name`. Local scope: non-secret label computation. Mesh registry state: development-qualified **only for fixed synthetic status/time projection**, based on [Mesh PR #152](https://github.com/GoreeCloud/mesh/pull/152), protected merge da156e13b0f85640ec606d68aca5dde78932f689 and the exact pinned UCLI protected source 8cfe41d4b1fb17ee87b99a494a02512a3c1662fc. The actual-source smoke passed in PR and post-merge CI (47668716058 and 47668903480). Independent injected fixture grants, malformed receipt rejection, timeout, denial, outage and recovery were tested; actual production Identity, GoreeShield and Wardveil controls remain unqualified. No caller-selected service, purpose, scope, secret fields, vault access, arbitrary subprocess dispatch, private label transmission, remote execution or production authorization. The local registry is not an operational Mesh connector.

## Validation

Run `python3 -B -m unittest discover -s tests -v` from reviewed source. Tests use synthetic labels only. No new dependencies.
