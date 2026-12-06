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
