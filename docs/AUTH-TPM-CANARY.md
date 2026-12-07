# TPM credential delivery canary — development only

Owner-local, synthetic-only rehearsal for systemd 255 on a Linux host with a
pre-existing host credential key and accessible TPM 2.0. No actual credentials
are accepted. Do not run from an unreviewed or user-writable source tree as
root. Review source, pin exact digest, and stage a root-owned copy through an
authorized owner-controlled administrator session. No remote privilege
escalation, unattended activation or production enrollment is authorized.

Preview: `python3 -I -B tools/auth_tpm_canary.py` (no execution).
After explicit operator approval of the exact reviewed source, use
`sudo /usr/bin/python3 -I -B /root/<reviewed-canary.py> --apply-synthetic`
in the authorized local/SSH terminal. Do not grant sudo or device access to
the remote assistant. The script requires an existing root-owned host key,
TPM support and a tmpfs /run. It will not create a missing host key by design.
It creates only a private transient synthetic test envelope in /run and a
unique transient systemd service. The test payload is 32 random bytes, passed
via stdin and delivered by LoadCredentialEncrypted to an isolated dynamic
user; only its synthetic SHA-256 is passed as a service argument. No secret,
raw subprocess output, encrypted blob, device identity or path is printed.
The unit uses no network and is collected; cleanup removes only the
temporary directory. Timeouts and failure stop the test; the systemd unit
has independent runtime limits. On an interrupted run, the operator must
check for an exact leftover synthetic unit/directory before any retry.

PCR 7 is a **synthetic test policy only**. Secure Boot off, firmware changes,
measured boot, disk protection and reboot/recovery remain distinct gates.
The positive control confirms service delivery, a changed binary envelope
must fail direct decrypt, and the original must still pass delivery.
A failed decrypt is an observed rejection, not proof of its specific cause.
No claim of reboot, mount, provider identity, security compliance, or
production readiness follows even if all four synthetic checks pass.

No production or remote execution capability is registered. This helper is
a development qualification harness, not a stable UCLI command. Keep the
headless authentication doctor PR independent and do not change existing
GNOME Keyring, desktop access, active mounts or credential storage.
