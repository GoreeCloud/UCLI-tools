# Offline channel-scoped release packaging

Development remains the default packaging and verification channel. It produces three
native CLI archives (Linux AMD64, Linux ARM64, Android ARM64) and a source
archive, plus canonical MANIFEST.json containing exact source commit, version,
toolchain, development channel, file sizes and SHA-256 hashes. The packager itself does not
publish, install, extract a received archive, create production signing keys,
or designate Stable. Android output is a native CLI, not an APK.

Prerequisites: reviewed Git checkout, trusted Go toolchain, Python 3.12+ and
OpenSSH ssh-keygen with SSH signature support; trusted local filesystem,
private scratch/output directories and independently provisioned trust.
No module downloads are needed by the native runtime. The packager resolves
exactly one ADM source layout from the supplied full Git commit: historical
standalone root or consolidated UCLI tools/adm. The latter archives only the
committed tools/adm subtree (with its directory prefix) and builds there;
Documentor and unrelated UCLI files are excluded. Missing, ambiguous or
unsupported layout entries are rejected. Historical root archives, manifest
schema, artifact names and signing namespaces retain compatibility; the
signed source_commit identifies the complete reviewed commit, not a subtree
hash or a new signing identity. Both exact historical and consolidated
development layouts are exercised in required CI. Build with explicit
immutable reviewed commit; no dirty-tree source enters the archives. Same
toolchain and environment required for byte reproducibility. Failure may leave
partial output in the newly created directory; discard only that known
candidate after inspection. Never reuse an existing output directory.

```sh
python3 -B qualification/release/package.py build \
  --source-ref FULL_REVIEWED_COMMIT --output /absolute/private/new-package-dir
```

Unsigned packages are not distribution-ready. After verifying provenance and
receiving owner approval of an independently managed signing identity, an
authorized signer can sign the exact manifest. The key remains with its
owner; never store it in source, logs, artifacts or an unreviewed CI secret.

```sh
ssh-keygen -Y sign -f /private/owner-signing-key \
  -n goreecloud-cli-adm-release-v1 /absolute/private/new-package-dir/MANIFEST.json
python3 -B qualification/release/package.py verify \
  --directory /absolute/private/new-package-dir \
  --allowed-signers /independently/provisioned/allowed-signers \
  --principal APPROVED_PRINCIPAL --source-ref FULL_REVIEWED_COMMIT
```

The verifier requires an independently authenticated allowed-signers record,
not a key shipped by a package publisher. Establish identity, fingerprint,
purpose, rotation/revocation and recovery through an authorized owner channel
before trusting real signatures. Verification checks the signed bytes before
decoding, rejects noncanonical/duplicate fields, validates the expected
commit and development channel and checks four fixed-name files. It does not
prove semantic safety, freshness, Stable status, installation or authorization
of the publisher. Do not mutate package files between verification and use;
a trusted private parent and local OS principal are required. This verifier
is not a sandbox or a race-free installer for hostile shared directories.

The packages include the project's MIT notice and reviewed Go toolchain
LICENSE/PATENTS plus available golang.org/x vendor notices (conservative
superset); this is not a legal-compliance or component-SBOM certification.
The source archive contains committed files including the separate test
fixture, but no downloaded SDK source or binaries.

## Reproducible qualification

```sh
python3 -B qualification/release/test_package.py FULL_REVIEWED_COMMIT
```

On December 3, 2026, protected CLI-ADM 6221190abf37a4f1e5e6dddc04c0c350583f07c6
was built twice with Go 1.27.4 on Linux AMD64 and Python 3.12.3.
Three binary archives, exact-source archive and manifest matched byte-for-byte.
Ephemeral Ed25519 signing, wrong principal/commit/signer/namespace denial,
unsigned/altered manifest denial, signed duplicate/noncanonical manifest
denial, tampered/symlink artifact denial, bundled-trust and existing output
refusal passed. Test keys and test packages were removed. Hosted CI runs
the same fixture on its own exact checked-out source; no production keys
or publish permission. Native Linux ARM64 runtime, representative live
providers, signed production distribution, secure installation/rollback
and applicable MIPS acceptance remain open.

See [private signed installation and proposed signing trust model](INSTALL.md). The integrated fixture now also qualifies explicit reverified activation/rollback, signer overlap and withdrawal, no-clobber, lock and deactivation in a disposable Linux AMD64 prefix. No default installation or production trust.


## Explicit Stable channel (qualification mechanism, not a release)

Stable requires a separately reviewed exact commit whose native source
version is numeric MAJOR.MINOR.PATCH, an explicit matching
`--channel stable --expected-version VERSION`, and a detached signature
with namespace `goreecloud-cli-adm-stable-v1`. Verification independently
requires the expected version, commit and purpose-authorized trust.
Development manifests, development-purpose signatures, and prerelease
versions are refused; existing development verification is unchanged.
The owner must separately approve the Stable signing purpose and provision
its independent trust record. A signature authenticates bytes, not release
readiness. Do not sign, publish or promote until mandatory acceptance gates
have passed. The actual native version remains 0.6.3-dev.

The disposable test builds a real synthetic numeric-version native source
in a temporary repository, signs only with fixture keys, rejects cross-channel
use and exercises private native install/deactivate. It never uses an owner key
or creates an official release. See INSTALL.md for prefix isolation.


The native CI dispatcher `test_release.py EXACT_COMMIT` reads the committed
version, preserves the historical development regression when qualifying
numeric source, and verifies repeat-built exact Stable candidate archives,
fixture-only signature denial/acceptance, native version, tamper refusal,
activation/deactivation and retained reactivation. This permits future
numeric-version CI without removing the development regression or asserting
release readiness from fixture keys.
