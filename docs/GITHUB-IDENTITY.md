# GitHub identity verification — development candidate

Linux only. Not a credential broker, authorization boundary, persistent login,
release, sandbox or Mesh connection. No actual Vaultwarden retrieval or token
creation. Do not use real credentials until independent owner-local acceptance
and the applicable security gates pass. Never enter secrets via remote sessions
or CI. The expected public GitHub account is GoreeCloud.

Commands from reviewed source:
- `python3 -B -m ucli github doctor`: metadata only, JSON readiness flags,
  no subprocess, network or credential read. Exit 0 means inspection completed,
  not that readiness is true. Non-Linux reports not ready.
- `python3 -B -m ucli github verify`: private interactive terminal required,
  hidden input, no arbitrary command/account/host/path parameters. Fixed
  identity-only GitHub CLI request; no repository mutation. Exit 0 means
  returned identity matches, exit 1 means refusal or failure, not token scope
  verification. Never use this in an assistant-controlled terminal.

Root-owned regular executable at /usr/bin/gh and root-owned non-writable
directory chain required. Fine-grained PAT shape check is provisional and
not proof of authorization. Explicit child environment and private temporary
configuration avoid inherited authentication/proxy/debug settings and default
configuration. No plaintext token file or token in argv. Core dumps disabled
before prompting. Output bounded to 128 bytes and nominal deadline 15 seconds;
stderr discarded, failure sanitized, process group termination on handled
failure. Private configuration removed on normal/handled exit.

Limitations: same-UID and privileged processes, tracing, swap and compromised
executables can expose secrets. Python cannot guarantee memory erasure.
Metadata checks do not establish executable provenance or eliminate path
races. TTY presence does not establish owner identity. The process-group
cleanup is not a sandbox, does not contain escaped descendants, and cannot
guarantee cleanup on forced termination or uninterruptible kernel operations.
No claim of secure persistent storage, fine-grained permission testing,
credential rotation, signing, or production readiness. Do not replace existing
credentials or revoke old ones based on this probe.

Verification: isolated synthetic tests, including actual Linux child-process
output/deadline cases; Windows/macOS skip Linux-only execution tests. Full
protected CI and integration review required. Both registry entries remain
required-unqualified, remote_execution_allowed=false and
production_authorized=false. Future Mesh connection must be separately
authorized, status-only, bounded, deny-first, with identity/privacy/security
permits and positive, denial, malformed, outage and recovery tests. No live
token, unlock session, user-supplied command or credential prompt across Mesh.

Next gate: qualify a separately enrolled exact-item restricted Vaultwarden
profile and scoped device credentials; no broad personal unlock automation.

## Exact-item owner-local Vaultwarden adapter (development only)

`ucli github verify-vault` is a separate unqualified candidate. It is not an
automation or persistent-authentication mechanism. Do not run it with real
credentials until independent review and owner-local acceptance. The owner
must privately establish an unlocked session using the existing gc-vault
profile, supply the exact existing login item's UUID (not a title search),
expected vault HTTPS origin and account, independently reviewed wrapper and
binary digests, and explicit one-read consent. The command neither logs in
nor unlocks, changes, creates or locks vault records. No personal session may
be delegated to a remote or scheduled process; the owner locks the vault and
clears the parent session after use. The user can retrieve the item ID privately
from the existing vault; never disclose an ID, password or session in chat.

The fixed wrapper uses the existing personal profile. Status must match
the expected account/origin and be unlocked before a single exact-item get.
Response cap 64 KiB, 15 seconds per call, strict JSON duplicate-key and
item-ID/type/deletion/PAT checks. No name lookup, item listing, fallback,
arbitrary command or external return of the credential. The full selected
login record may be decrypted in memory by the provider; only its selected
password feeds the fixed GitHub identity probe, with no vault session in
the GitHub child environment. This is data minimization within the selected
record, not server-enforced per-item authorization. Owner session remains
sensitive and can access the broader vault. The existing synthetic automation
profile is not used.

Owner-only executable modes and independent hashes are preliminary
provenance checks, not proof against same-UID replacement, races or compromised
dependencies. No remote SSH/CI invocation, but environment and terminal
checks alone cannot establish owner identity. Never run this in recorded
remote tooling; no automated unlock, persistent token storage, signing or
production claim. Python cannot guarantee memory erasure. Force termination
or an untrusted provider may leave sensitive state. Existing provider and
session handling require independent live acceptance, including negative
scope, revocation, error and cleanup cases. Actual scoped Mesh connection
remains a separate gate and must never expose vault or token access.

### Offline integration acceptance

`python3 -B -m unittest discover -s tests -p 'test_github_vault_integration.py' -v` exercises real disposable Linux child executables with synthetic session and token fixtures. Owner/TTY checks are mocked only within tests. Includes exact two-provider call order, credential separation, consent/remote/missing-session denial, executable pin and mode/link refusal, locked status, malformed/oversized/failed item responses and sanitized errors. No real service, account, credential or server authorization is tested. This does not replace independent live provider acceptance.
