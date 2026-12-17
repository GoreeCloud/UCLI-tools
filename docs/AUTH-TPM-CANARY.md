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

## Strengthened synthetic supervisor boundary

The Identity hosted tests established the selected systemd sandbox controls and
named-user credential ACL contract on disposable Ubuntu VMs. This UCLI helper
remains a separate TPM transport rehearsal, not the exact Identity reader.
Its transient unit now explicitly empties both capability sets, blocks network
syscalls/IP traffic, protects kernel and device surfaces, bounds tasks to 64,
and forbids restart. Pre-existing unit names are refused. Every submitted
unit is checked for collection even on timeout; a corrective stop cannot turn
a trial into a pass, and unverifiable cleanup stops the rehearsal. Successful
receipt additionally requires the private volatile directory to be absent.
The mocked tests do not prove hardware or live manager enforcement. Do not
weaken the controls to make the helper pass on a family device.

## Independent recovery acceptance gate (design, not implementation)

Host+TPM ciphertext is device/policy-bound and is not a portable backup. A
separate owner-controlled recovery method must be qualified before any real
credential enrollment: an independently encrypted recovery package with a
separately held recovery credential; authenticated manifest binding the exact
approved scope, credential generation and expiry; offline restore into an
isolated test environment without access to the original TPM or host key;
wrong recovery key, altered package, stale generation and wrong scope refusal;
explicit re-enrollment on a replacement device only after owner approval; and
verification that the prior credential is revoked or superseded. Reuse the
existing GoreeCloud Vault and backup/recovery process rather than creating a
second production vault. A positive repeat on the same TPM is not independent
recovery. No recovery package, passphrase, real secret or reboot is authorized
or created by this helper. Separate hardware testing requires the exact
reviewed root-owned copy and an owner-controlled administrator session.
