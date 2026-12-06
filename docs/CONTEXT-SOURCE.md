# Owner-local AI-OS context source (development)

This internal UCLI library reuses the existing pinned gc-services 0.3.10
headless subprocess boundary. It has no CLI leaf, new endpoint, credential
enrollment, Mesh exposure, provider call or automatic runtime registration.
The owner-side worker must supply a separately approved SHA-256 of the exact
private config plus explicit approval, never a pin derived from observed
drift. The config uses the existing headless schema; it binds the scoped DAV
root, absolute private context manifest and helper digest. The manifest is
separate from the 67-file wiki integrity baseline, and accepts exactly the
six root and two discovery record names in context_source.RECORDS. Do not
pass the scheduled monitor config to this component.

After config/manifest validation, version-check the pinned helper and issue
only fixed snapshot reads. Each returned file and metadata receipt is
validated before the next read. No link following, listings, writes, retry,
partial result or previous-success cache. The immutable mapping has a redacted representation but is private
in-process content; do not log, serialize to external systems or expose via
Mesh. An AI owner-side adapter may convert it to a private dict for the
separate AI context-admission component; verify exact cross-repository
contract and independent authorization before live use.

Bounds: Linux synchronous single-threaded worker; 8 KiB config/manifest and
metadata; 512 KiB per record, 2 MiB aggregate; 10 seconds per snapshot,
60-second aggregate deadline checked between calls, existing 5-second helper
version check. Reuses Helper.run with optional tighter child file size cap;
existing audit default unchanged. The output file is size-checked before
worker allocation. The helper may buffer network responses internally; the
file-size limit is not an address-space limit. Direct child timeout is not a
guarantee of descendant cancellation; qualify external process-group/cgroup
resource limits, cancellation, temporary-file cleanup, quiescent trusted
owner environment and actual helper provenance before live use. No atomic
server snapshot or adversarial filesystem guarantee. Do not claim live
MIPS or Mesh qualification. Any future Mesh integration may only project
explicitly scoped aggregate status, never private context or caller paths.

Synthetic tests use a disposable fictional helper, no credentials or network:
```sh
python3 -B -m unittest discover -s tests -p test_context_source.py -v
python3 -B -m unittest discover -s tests -q
```
No real config, approved manifest or private record is included.
