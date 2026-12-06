# UCLI Crypto — offline readiness foundation (development candidate)

These commands are reference and local runtime metadata only. They neither discover installed cryptographic algorithms comprehensively nor verify negotiated TLS/SSH, certificate chains, storage encryption, key custody, or compliance.

    python3 -B -m ucli crypto inventory
    python3 -B -m ucli crypto classify key-establishment X25519MLKEM768
    python3 -B -m ucli crypto classify signature ed25519
    python3 -B -m ucli crypto runtime

Use only public algorithm identifiers, never credentials, keys, paths, endpoints, private hostnames or sensitive input. Arguments may appear in shell history or process listings. Classification is role-specific, deliberately bounded and not exhaustive. An unknown identifier or role mismatch produces recognized=false, not a passing security result. Invalid purpose or malformed tokens fail with a generic diagnostic. Runtime describes Python's linked TLS library and TLS 1.3 API availability; native OpenSSL/OpenSSH and service capabilities may differ. All outputs explicitly deny live negotiation verification and deployment compliance assessment.

Key-establishment hybrids are not post-quantum signatures. Symmetric encryption has a different threat model from public-key cryptography; key sizes, parameters, implementation and recovery still matter. No custom cryptography, external processes, network requests, key access, service mutation, credential access or telemetry is implemented by these commands.

References: NIST FIPS 203, 204, 205 (https://csrc.nist.gov/projects/post-quantum-cryptography); OpenSSH post-quantum guidance (https://www.openssh.com/pq.html). Algorithm coverage is a curated reference, not NIST validation or product certification.

## Mesh contract boundary

Each new capability is registered required-unqualified, remote execution disabled and production authorization false. Proposed v1 development contract: a fixed synthetic classification fixture, no caller-supplied algorithm or host inputs, returning only schema version and passed/failed status. Identity authorization and Wardveil/GoreeShield policy must be applied in Mesh; arbitrary UCLI invocation, local runtime metadata and full inventory are not exported. Require source-owned exact commit and digest, positive/negative synthetic tests, deny unknown capability and unexpected input, bounded execution, failure without raw output, and explicit production gates. This document does not constitute an operational Mesh connection.

Next: qualify actual source-owned Mesh adapter; separately design bounded local native capability discovery and explicitly authorized transport probes, with independent certificate verification, no private-key reads, no downgrade, and no automatic remediation. Preserve unknown states and recovery access.
