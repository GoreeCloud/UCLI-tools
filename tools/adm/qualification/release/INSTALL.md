# Private signed development installation (Linux)

The installer uses the existing detached-signature verifier and the exact
verified archive bytes, with a bounded manual file allowlist. It never extracts
arbitrary tar paths. Native Linux AMD64 and ARM64 are recognized; only AMD64
installation/runtime is qualified. Android output is not an APK and this
installer does not install it.

Use a reviewed checkout, Python 3.12+, OpenSSH, a trusted owner-controlled
filesystem and independently authenticated signer list. Do not run as root.
Package and installation directories must be separate; the trust file must
be outside both. Use a fresh private prefix, not a system directory or an
existing application directory. No PATH, shell startup, service, queue or
download changes. The prefix's parent and ancestors must be trusted; the
installer is not a sandbox against a malicious same-UID process.

```sh
python3 -B qualification/release/install.py init --prefix /absolute/private/new-install
python3 -B qualification/release/install.py status --prefix /absolute/private/new-install
python3 -B qualification/release/install.py activate \
  --prefix /absolute/private/new-install --directory /absolute/private/signed-packages \
  --allowed-signers /independent/trust-file --principal APPROVED_PRINCIPAL \
  --source-ref FULL_REVIEWED_COMMIT --expected-current none
/absolute/private/new-install/current/gc-adm version
```

Activation returns an exact release ID containing source commit and archive
digest. Status reports the current pointer, not a fresh signature verification
or runtime health assertion. Subsequent upgrade/rollback uses activate again
with the exact current release ID (not just the version), the independently
reviewed target commit and its signed bundle. Every activation verifies all
four archive hashes, then stages only permitted files with private modes.
Retained releases are checked byte-for-byte before reactivation. The lock
rejects concurrent changes; files and directories are fsynced and the relative
current symlink is replaced atomically. Failure before pointer replacement
leaves the previous pointer; a failure during/after replacement can be
ambiguous, so inspect status and re-verify before taking further action.
No automatic downgrade or automatic execution. Keep approved signed bundles
available for rollback. A crash can leave private staging directories; inspect
before removing only known scratch contents. Power-loss recovery is unqualified.

```sh
python3 -B qualification/release/install.py deactivate \
  --prefix /absolute/private/new-install --expected-current EXACT_CURRENT_RELEASE_ID
```

Deactivation removes only the managed current pointer. Retained releases
remain for recovery; no recursive uninstall or user-data deletion is offered.
Stop running processes separately before deactivation or upgrade as appropriate.
This does not revoke already-running executable instances.

## Proposed owner signing trust model (not provisioned)

Prefer a dedicated owner-controlled offline release-signing identity, distinct
from account login, SSH host access and development fixture keys. Select the
actual identity and authenticate its public fingerprint with the founder
through a separate trusted channel. Record exact approved principal, namespace
goreecloud-cli-adm-release-v1, public fingerprint, source and channel scope,
approver, date and recovery location in the authoritative private records.
Do not put private keys in GitHub, OpenCloud plaintext, CLI arguments containing
secret material, or assistant logs. Use an owner-approved protected key store,
encrypted independent backup and tested recovery; require owner-controlled
signing of an inspected exact manifest. CI has read-only contents and uses
disposable test keys only. No production keys or trust roots were created.

Rotation: independently authenticate the successor public key; temporarily
authorize both keys only during the approved overlap; verify a successor-signed
bundle, then distribute the updated independently authenticated trust list
without the retired key. Verify denial of the retired signer. Do not trust a
list delivered inside a package. Compromise: withdraw affected trust, stop
affected processes, explicitly deactivate affected installs, investigate and
requalify source; re-sign a reviewed recovery bundle only with an approved
uncompromised identity. A trust-list change does not automatically propagate,
disable active code, or prove revocation on every device. Recovery of the old
key is not required to roll back to separately reviewed and newly signed bytes.
Actual secure storage, identity approval, independent trust distribution,
revocation propagation and recovery remain production gates.

## Evidence

December 3, 2026: the integrated package fixture built protected source
4e57acec10c830aba1bc1e03ee932bd2c1e3955b and prior source
6221190abf37a4f1e5e6dddc04c0c350583f07c6. Both are 0.6.3-dev, with the same
native runtime. Disposable distinct signers exercised initial install,
compare-and-swap upgrade, explicit reverified rollback, overlap and removal
of old trust, refusal of revoked signer rollback, modified retained binary
refusal, lock, stale removal and safe deactivation. Unsafe member path and
wrong ELF architecture were refused. Both active executables reported the
expected version. No real trust, PATH/default install or production release.
Run python3 -B qualification/release/test_package.py FULL_REVIEWED_COMMIT
from the reviewed checkout; it requires retained pinned prior source history.

Native Linux ARM64 qualification is now included in the hosted linux-arm64 job, which runs the same private signed-install and rollback fixture. Check the actual successful run before claiming ARM64 acceptance. No user ARM64 host has been modified.

PR #8 native hosted Linux ARM64 acceptance passed with Go 1.26.11 linux/arm64, 60 race-test entries, reproducible native executable and full private installation/rollback/rotation fixture. Exact-head run 47228887168 and post-merge run 47229236589 passed. No personal ARM64 device or production signing/default installation claim.


## Explicit Stable install isolation (qualification mechanism)

Use `--channel stable` for init, status, activate and deactivate, with
a new private prefix. Stable activation additionally requires
`--expected-version VERSION`, an exact reviewed source commit and an
independently provisioned Stable-purpose signer record. Stable and development
prefix markers are distinct; cross-channel operations are refused. The
development default and existing private development prefixes are unchanged.
No PATH update, system install, production trust, release publication or
automatic channel migration is performed. Qualification of this mechanism
does not establish acceptance of any actual Stable artifact.
