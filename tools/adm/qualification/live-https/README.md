# Representative live HTTPS qualification

December 3, 2026 CST. Native CLI-ADM 0.6.3-dev Linux AMD64 executable,
previously qualified from source 186129b, identical native runtime to
protected main eacec2f. Artifact SHA-256 manifest checked before execution.
Two bounded public-provider cases passed on the authorized development laptop.
Neither downloaded object was executed. No account credential, production
queue, remote write, installation or new runtime dependency.

## Public owner object

Public GitHub raw LICENSE at immutable commit
98cfc8798de42e91978e0e48f1bdbf216db26b62.
Expected SHA-256 independently derived from the local Git object:
cf6d03d1d5b1a0bf28ce369c3df4a9386ca5fe1449014a2f540a8d21181a10f6.
Exact bytes matched; repeat refused to overwrite and preserved the output.
Small-file case only, not active four-way segmentation.

## Public source distribution, segmented crash recovery

Publisher checksum: https://go.dev/dl/
Object: https://dl.google.com/go/go1.26.11.src.tar.gz
Size: 34192889 bytes. Expected SHA-256:
d44101b0ff27ed2a4c75ad46c17b9c74359209e2eb2ca7c9df6cb4fdb68e1969.

A one-byte HTTPS range probe returned 206, exact Content-Range and strong
ETag. Four range workers, 1 MiB chunks, 40 MiB maximum, one retry per request,
30-second request timeout, initial shared cap 2048 KiB/s. The private
fixture killed only its own CLI process after observing four 1 MiB staged
segments with matching sidecar SHA-256 values. No final output existed.
The fixture modified one byte of its own first segment without modifying
the sidecar. On restart, with identical chunk size/URL/digest and cap
4096 KiB/s, polling confirmed three intact segments retained their
inode, modification time and digest while the altered segment was replaced
and matched its original digest. The final 34192889-byte archive matched the
official publisher hash. Progress reached 100%, verified publication removed
the recovery directory, repeat download refused the existing output, and
the verified archive was deleted. Only sanitized local test logs retained.
Resumed execution reported 8.08s; this was rate-limited, not a benchmark.

## Reproduction boundary

Use a reviewed executable with independently verified artifact SHA-256,
a fresh owner-only scratch directory, and an explicitly approved source
object with independent checksum and expected size. Recheck the provider's
range and strong validator support. Example (do not use a real download):

```sh
gc-adm get --threads 4 --chunk-mib 1 --max-mib 40 \
  --timeout 30s --retries 1 --rate-kib 2048 --progress \
  --sha256 d44101b0ff27ed2a4c75ad46c17b9c74359209e2eb2ca7c9df6cb4fdb68e1969 \
  --out /absolute/private/scratch/source.tar.gz \
  https://dl.google.com/go/go1.26.11.src.tar.gz
```

For a controlled interruption, supervise only the process launched for this
test; do not kill by executable name or affect unrelated transfers. Check
staged part files and their SHA-256 sidecars independently; status counts
staged data but does not verify it. Resume with the same URL, chunk size,
checksum and destination. Only a disposable fixture may deliberately alter
a staged file. Verify final size and SHA-256 independently; failure blocks
acceptance. Remove only the test's verified scratch files. No CI calls to
the public provider: the live exercise is opt-in and bounded.

This is representative live HTTPS acceptance, not exhaustive real-provider,
authenticated HTTPS, WebDAV, Metalink/mirror, FTP/FTPS, performance, production
MIPS, signing or Stable qualification.
## Live mirror and Metalink qualification — December 4, 2026

Same verified 0.6.3-dev Linux AMD64 executable, unchanged native runtime.
Live ordered mirror transfer used immutable public GitHub raw README.md
then LICENSE at eacec2f1df64dd907a289ea4b9079bd776834e8d. The expected
LICENSE SHA-256 was independently derived from the local Git object.
The wrong-content first source failed final checksum, its assembled bytes
matched the separate README object in its own private recovery directory,
and the second source published the exact LICENSE. No-clobber passed.
This is intentional negative-test failover, not two equivalent mirrors.

A local Metalink v4 manifest supplied the public owner LICENSE (priority 1)
and official Go 1.26.11 source archive (priority 2), in reversed XML order.
Offline inspection sorted by priority. Missing origin approval and
independent digest mismatch were rejected before creating recovery state.
With both HTTPS origins explicitly approved, the first wrong-size source
was rejected; the second published exactly 34192889 bytes and the publisher
SHA-256 listed above. Failed-source state was separate; no-clobber passed.
No remote manifest service, credentials, live WebDAV, FTPS, or authenticated
HTTPS acceptance claimed. Test payloads and private recovery directories
were removed; no downloaded content executed. Sanitized local receipt:
LIVE_MIRROR_METALINK_PASS.

Example reproduction for reviewed public object pairs, with an independent
digest and private destination:

```sh
gc-adm mirror --out FILE --sha256 EXPECTED_SHA256 --max-mib 1 --threads 4 \
  --retries 0 --url APPROVED_FIRST_HTTPS_URL --url APPROVED_SECOND_HTTPS_URL
gc-adm metalink inspect --manifest FILE.meta4 --file ENTRY
gc-adm metalink get --manifest FILE.meta4 --file ENTRY --out FILE \
  --sha256 EXPECTED_SHA256 --max-mib 40 --threads 4 \
  --allow-origin https://raw.githubusercontent.com --allow-origin https://dl.google.com
```

Use only deliberately disposable test inputs for checksum/size mismatch.
Verify independent digest and exact size; no overwrite or arbitrary
recovery deletion. Bound live network tests; never run downloaded code.

## Live authenticated HTTPS and anonymous explicit FTPS — December 4, 2026

Verified 0.6.3-dev Linux AMD64 executable (prior artifact SHA-256
manifest checked; native runtime unchanged on protected bfeb9f0).
NASA SPDF documents public explicit FTPS at
https://spdf.gsfc.nasa.gov/ftps_readme.html. The test retrieved
ftp://spdf.gsfc.nasa.gov/pub/catalogs/00readme.txt using native
explicit FTPS, anonymous login, a 1 MiB cap, 25-second session
timeout and a checksum independently derived from the corresponding
trusted HTTPS copy. Exact 3700 bytes and SHA-256
3634434d1413107429d6db465bb255f3cd9fea347263f149d03a1854467f66c0
matched. Repeat refused existing output; scratch payload removed.
No insecure fallback or certificate exception. This is anonymous
explicit FTPS acceptance, not plaintext FTP, account-authenticated
FTP, all servers, or independently publisher-signed content.

Public HTTP testing provider https://httpbin.io/ documents Basic and
Bearer challenge endpoints. First attempted alternative httpbingo.org
returned HTTP 402 before native client testing; no payment or bypass.
httpbin.io returned 401 without authorization and 200 for disposable,
fictional fixture values using an independent HTTPS reference client.
Native exact-URL credential-file transfers for both modes matched
the independently retrieved response bytes and SHA-256. Mismatched
credential URL was refused. Test credential files and payloads removed;
only sanitized pass/failure receipts retained. No real account, production
credential store, or remote application authorization was exercised.

Reproduction requires an independently reviewed, approved test provider,
bounded output/time, exact matching credential URL and owner-only temporary
fixture file. Do not put actual credentials in a URL or test provider.
Do not use an arbitrary hash obtained from the same untrusted response as
a substitute for a publisher checksum for a real download. The independent
reference client here measures cross-client interoperability on disposable
content. Live WebDAV, plaintext FTP, real credential management and
production integration remain unqualified.
