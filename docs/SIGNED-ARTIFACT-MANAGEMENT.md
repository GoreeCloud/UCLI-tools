# Signed artifact management (development only)

Tracks issue #18. This is a separate Linux AMD64 owner-local controller, not
an installation or release authorization. Existing unsigned development
commands and schema 3 launcher remain unchanged. Never use them as the
authority for a signed workspace.

## Layout and trust

Use a new canonical owner-private workspace, with private artifact-layout
file containing exactly ucli-artifact-layout-v1 followed by LF, releases/,
approvals/ and trust/ directories. Each artifact ID is the SHA-256 of exact
independently reviewed schema 1 manifest bytes; store payload under
releases/ARTIFACT_ID and manifest/signature under approvals/ARTIFACT_ID.json
and approvals/ARTIFACT_ID.json.sig. Source commit remains separately bound
to manifest, policy, SOURCE-COMMIT and selection. Different distributions
from the same source commit can coexist. No automatic migration.

Use independently reviewed detached OpenSSH signatures for namespace
goreecloud-ucli-fleet-development-v1. Trust/allowed-signers (lowercase
trust directory) is an owner-approved private file; pin its exact digest
and principal independently. Fixture keys are not release keys. Owner
identity, rotation, revocation, backup and release acceptance remain
separate manual requirements; no self-approval or signing service.

Policy schema 6 has schema_version, runtime (same device-specific schema 3
runtime object), releases (up to 64 artifact IDs mapped to approval_sha256,
source_commit and catalog_sha256), and signing (principal, trust_sha256,
verifier_files). approval_sha256 must equal the artifact ID. verifier_files
maps exact canonical installed OpenSSH executable, loader and startup
library paths to sha256, bytes and mode (Python octal string). Independently
review and pin the policy and controller manifest. No baseline replacement
or policy generation is automatic.

## Independent entrypoints

Pin each bootstrap independently and invoke with trusted absolute Python
and -I -B. Both require exact flat controller source manifest schema 1,
private file ownership, exact inventory and source digests before import.

    PYTHON -I -B SIGNED_LIFECYCLE_BOOTSTRAP CONTROLLER MANIFEST MANIFEST_SHA256 WORKSPACE POLICY POLICY_SHA256 admit ARTIFACT_ID
    PYTHON -I -B SIGNED_LIFECYCLE_BOOTSTRAP CONTROLLER MANIFEST MANIFEST_SHA256 WORKSPACE POLICY POLICY_SHA256 activate ARTIFACT_ID EXPECTED_STATE
    PYTHON -I -B SIGNED_LIFECYCLE_BOOTSTRAP CONTROLLER MANIFEST MANIFEST_SHA256 WORKSPACE POLICY POLICY_SHA256 recover ARTIFACT_ID EXPECTED_STATE
    PYTHON -I -B SIGNED_FLEET_BOOTSTRAP CONTROLLER MANIFEST MANIFEST_SHA256 WORKSPACE POLICY POLICY_SHA256 -- --version

Activate/recover preview by default; explicit --apply performs fixed health
checks and commits selection schema 2 transactionally. Initial expected
state is absent; subsequent changes require the exact state digest. Recovery
must match retained previous artifact. Recheck signature, trust and payload
before execution/commit. Lock contention, stale state, wrong source or
artifact, unsigned release and old policy/workspace fail closed. Preserve
both payloads and original launcher. Reconcile uncertain writes before retry.

## Boundaries

Trusted quiescent owner-local files and cooperating writers only.
OpenSSH startup dependency checking is not comprehensive dynamic runtime
attestation, independently signed package provenance or a hostile-host defense.
Python startup and bootstrap are independent trust anchors. Fixed health
probes are not an OS sandbox. No remote execution, service credentials,
automatic migration, automatic rollback, owner key provisioning or default
launcher change. No official signature or redistribution rights inferred.
Mesh and other mandatory platform operational acceptance remain outstanding.

## Regression qualification

Existing test suites remain unchanged. Linux AMD64 fixtures use disposable
signing keys, synthetic payloads and mocked health/runtime boundaries.
Separate real-runtime device qualification is required for each accepted
controller and artifact. Cross-platform CI must not imply Linux signing
qualification on other operating systems.
