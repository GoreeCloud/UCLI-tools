# Independent MCP SDK acceptance

This is an independent Linux AMD64 development-only client fixture, not a runtime dependency, a distributed binary, a Mesh connector or a Stable release gate waiver. It tests the exact reviewed CLI executable through real stdio pipes. No external URL is contacted. Use only disposable state, no credentials and an isolated network-disabled environment.

## Evidence and dependency boundaries

December 3, 2026: CLI-ADM 0.6.3-dev protected main 33459e5d03c4371dc5ac906702e23ab80b9d0672 has the same source tree as hardware-qualified candidate 186129b. The original fixture passed official Go MCP SDK v1.9.0 (source a6e937f87440453759a4f21604ee9640372d350d) for both protocol 2025-11-25 and 2026-07-28. The maintained fixture also requires explicit denial and unchanged queue bytes after calls.

The nested Go module pins SDK test dependencies only; the parent executable remains standard-library-only. No SDK source or binary is included. The SDK upstream LICENSE records an MIT/Apache-2.0 transition, with CC-BY-4.0 for applicable documentation. The test dependency graph was checksum-verified, its notices inventoried, and package source screened. OSV reported GO-2026-5024 in x/sys v0.41.0; the affected Windows package is absent from the Linux import graph. Do not infer Windows acceptance or overall security certification. Recheck advisories and licenses before updating or executing dependencies; third-party redistribution needs separate notice/rights review.

## Reproduce in an isolated test environment

Prerequisites: reviewed Go 1.27 toolchain, Bubblewrap (user/network namespaces available), trusted Linux system libraries, known SHA-256 for a reviewed CLI-ADM Linux AMD64 executable, and a separate checksum-verified module cache prepared from this module's go.mod and go.sum. Do not use a global production credential environment. Fetching missing modules must be a separate, explicit preparation step; use the official Go proxy/checksum database and review retrieved source/dependencies before running. Do not run generators or upstream tests as part of this fixture.

Copy only main.go, write.go, go.mod, go.sum and the verified CLI binary (named gc-adm) into a fresh owner-only scratch directory. Set WORK to that absolute directory, MODULES to the absolute reviewed module cache, CACHE to a fresh private compilation cache, and GOROOT to the verified toolchain directory. The following Linux command uses no host home, network, inherited environment or agent sockets. The binary path inside the sandbox is fixed to /work/gc-adm.

```sh
bwrap --unshare-all --die-with-parent --new-session --cap-drop ALL --clearenv \
  --ro-bind /usr /usr --ro-bind /bin /bin --ro-bind /lib /lib --ro-bind /lib64 /lib64 \
  --ro-bind "$GOROOT" /toolchain --ro-bind "$MODULES" /modules \
  --bind "$WORK" /work --bind "$CACHE" /cache --tmpfs /tmp --dir /home/test \
  --proc /proc --dev /dev --chdir /work \
  --setenv HOME /home/test --setenv PATH /toolchain/bin:/usr/bin:/bin \
  --setenv GOROOT /toolchain --setenv GOMODCACHE /modules --setenv GOCACHE /cache \
  --setenv GOPROXY off --setenv GOSUMDB off --setenv GOTOOLCHAIN local --setenv CGO_ENABLED 0 \
  /bin/sh -eu -c '
    go list -mod=readonly -deps ./... > imported-packages.txt
    if grep -qx golang.org/x/sys/windows imported-packages.txt; then exit 1; fi
    go build -mod=readonly -trimpath -o sdk-fixture .
    go version -m sdk-fixture
    timeout 65s ./sdk-fixture
  '
```

Expect both read-only PASS lines, SDK_READONLY_INTEROP_PASS, legacy write PASS and SDK_WRITE_INTEROP_PASS. Check actual negotiated version, one allowed tool, one approved job, redaction, explicit denied start, continued reads and byte-identical queue, no output writes. Any mismatch blocks this qualification; retain sanitized evidence and discard scratch files. No root, production queue, network listener or persistent installation required. Not a proof of full MCP conformance, modern write support, official external app support, authenticated remote Identity, live Mesh, or full MIPS acceptance.

## Legacy write-enabled acceptance

December 3: the extended fixture launches the same verified binary with explicit owner-local write opt-in, a 1 MiB cap, one active job, two workers and exact approved IDs. A private TLS server runs only on the sandbox loopback interface; trust is injected into the child process using its disposable certificate file, never the host trust store. The first approved request waits for cancellation, then restart retrieves known bytes. Tests require deny-before-I/O for excluded IDs, existing destination and invalid arguments; duplicate/concurrent admission refusal; pause then restart; correct SHA-256 and completed file bytes; wrong-digest failure with no published output; pre-existing bytes unchanged; durable queue states on close. The fixture uses no production endpoints or credentials. Network namespace isolation permits disposable loopback, not external networking. This proves local legacy SDK write acceptance, not remote auth, modern write support or live Mesh.
