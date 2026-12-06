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

The classify capability is development-qualified only for the fixed synthetic status/time projection implemented in Mesh PR #159 (protected main 6fc2530b2a8420ab48e7ffcca88b2a23e6d579d7; four successful post-merge workflows). It pins the earlier exact UCLI source, not arbitrary current releases. No caller-supplied algorithm or host inputs. Inventory, runtime and native discovery remain required-unqualified. Remote execution and production authorization remain false for all. Identity authorization and Wardveil/GoreeShield policy must be applied in Mesh; arbitrary UCLI invocation, local runtime metadata and full inventory are not exported. Require source-owned exact commit and digest, positive/negative synthetic tests, deny unknown capability and unexpected input, bounded execution, failure without raw output, and explicit production gates. This document does not constitute an operational Mesh connection.

## Linux isolated native discovery

    python3 -B -m ucli crypto discover

This separate local command uses existing root-owned, non-writable-by-group/others, non-setuid regular executables at /usr/bin/bwrap, /usr/bin/openssl and /usr/bin/ssh. It requires a working Linux Bubblewrap namespace sandbox; no automatic installation, host fallback or privilege escalation. The fixed subprocesses are OpenSSL default-provider KEM listing, TLS group listing, and OpenSSH -F /dev/null -Q kex. No endpoint or configuration input. Read-only /usr, isolated network and other namespaces, dropped capabilities, no host home or /etc, synthetic passwd, clean environment, OpenSSL config disabled. Output is capped at 32 KiB and five seconds per probe; stderr and unrecognized identifiers never returned. A successful empty allowlist is not proof of algorithm absence beyond the exact listing. Unsupported platform/tool/option, sandbox failure, malformed output, timeout or size failure yields explicit unknown. Zero exit denotes a report, not success of every probe. No actual negotiation, effective configuration, private keys or service compliance assessment. Trust the verified OS binaries and local root-managed installation; sandbox is not a guarantee against compromised kernel or root.

Next: separately design explicitly authorized transport probes, with independent certificate verification, no private-key reads, no downgrade, and no automatic remediation. Preserve unknown states and recovery access.
