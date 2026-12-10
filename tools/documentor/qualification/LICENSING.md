# Documentor release licensing evidence

Development qualification checkpoint — December 6, 2026. Tracks [UCLI issue #5](https://github.com/GoreeCloud/UCLI-tools/issues/5). This is an artifact inventory, not legal clearance or Stable authorization.

## Exact current core wheel

- Protected UCLI source: `87d2d544fb30db2cc9f899a995da52212d9c1393`.
- CI run: [47662686390](https://github.com/GoreeCloud/UCLI-tools/actions/runs/47662686390); main-only provenance job succeeded.
- Wheel: `goreecloud_cli_documentor-0.25.1-py3-none-any.whl`.
- SHA-256: `8d7983ced4f3e0b9b6599289a2375922a222d90dda493bb0cfdaca5ae9136fc4`.
- All 35 ZIP members and RECORD entries verified; 29 Python members byte-identical to the exact reviewed source. The six remaining entries are distribution metadata. MIT license bytes match the root and module LICENSE. No third-party dependency package or native library bundled.
- No mandatory dependencies; optional extras: ReportLab PDF, python-pptx presentation, cryptography recovery. These are separately distributed and their selected environments still require review.
- The artifact has six attestations for identical bytes. The unique attestation for the exact commit and run above passed Cosign SLSA v1 verification against the UCLI Documentor workflow identity and GitHub OIDC issuer. No historical identity was rewritten.

## Exact qualification dependency wheels

All 36 unique package/version/hash pins in the three Linux x86_64 Python 3.12 qualification locks matched their version-specific PyPI artifact hashes. The wheel archives were inspected without installation, extraction or execution. All contained identifiable notice files (44 total); six contain native binary members. A declared license is not evidence that every embedded component obligation has been satisfied.

| Package | Version | Declared license | Notice files | Native binary members |
|---|---|---|---:|---:|
| annotated-types | 0.8.0 | MIT | 1 | 0 |
| anyio | 4.16.0 | MIT | 1 | 0 |
| attrs | 26.1.0 | MIT | 1 | 0 |
| cffi | 2.1.1 | MIT-0 | 1 | 1 |
| click | 8.5.1 | BSD-3-Clause | 1 | 0 |
| cryptography | 51.0.0 | Apache-2.0 OR BSD-3-Clause | 3 | 1 |
| et_xmlfile | 2.0.0 | MIT | 3 | 0 |
| h11 | 0.16.0 | MIT | 1 | 0 |
| httpcore2 | 2.17.0 | BSD-3-Clause | 1 | 0 |
| httpx2 | 2.17.0 | BSD-3-Clause | 1 | 0 |
| idna | 3.20 | BSD-3-Clause | 1 | 0 |
| jsonschema | 4.26.0 | MIT | 1 | 0 |
| jsonschema-specifications | 2025.9.1 | MIT | 1 | 0 |
| lxml | 6.2.1 | BSD-3-Clause | 2 | 7 |
| mcp | 2.3.0 | MIT | 1 | 0 |
| mcp-types | 2.3.0 | MIT | 1 | 0 |
| odfdo | 3.27.4 | Apache-2.0 | 2 | 0 |
| openpyxl | 3.1.5 | MIT | 1 | 0 |
| opentelemetry-api | 1.45.3 | Apache-2.0 | 1 | 0 |
| pillow | 13.0.0 | MIT-CMU | 1 | 26 |
| pycparser | 3.12 | BSD-3-Clause | 1 | 0 |
| pydantic | 2.14.4 | MIT | 1 | 0 |
| pydantic_core | 2.50.5 | MIT | 1 | 1 |
| PyJWT | 2.15.1 | MIT | 2 | 0 |
| python-docx | 1.2.0 | MIT | 1 | 0 |
| python-multipart | 0.0.34 | Apache-2.0 | 1 | 0 |
| python-pptx | 1.0.2 | MIT | 1 | 0 |
| referencing | 0.37.0 | MIT | 1 | 0 |
| rpds-py | 2026.9.1 | MIT | 1 | 1 |
| sse-starlette | 3.7.1 | BSD-3-Clause | 2 | 0 |
| starlette | 1.10.0 | BSD-3-Clause | 1 | 0 |
| truststore | 0.10.5 | MIT | 1 | 0 |
| typing-inspection | 0.4.5 | MIT | 1 | 0 |
| typing_extensions | 4.16.0 | PSF-2.0 | 1 | 0 |
| uvicorn | 0.55.0 | BSD-3-Clause | 1 | 0 |
| xlsxwriter | 3.3.5 | BSD-2-Clause | 1 | 0 |

Lock SHA-256 values:

- office: `a02415dd178348e1f7def8281eca8f2473311bc69c9d1d4635a7d9e1410173ac`.
- sdk: `01d86269883b2fb709525b9eec577b39e2fa7c0719807fe3d3435c6ffc576f9d`.
- structured: `085c13c52961b8ba5ba47b9fd5e0d2d89b6956894669ba9bebd4be3b77437326`.

The hash-bound inventory of the exact wheel, dependency filenames, SHA-256 hashes, notice member hashes and native member paths is in [licensing-evidence.json](licensing-evidence.json). The inventory records upstream metadata and file presence; it does not replace required license texts, notices or source offers.

## System qualification tools

The hosted job recorded ReportLab 4.1.0-4, Poppler utilities 24.02.0-1ubuntu9.11 and LibreOffice Writer/Calc/Impress 4:24.2.7-0ubuntu0.24.04.7. DejaVu font files were staged from the signed distribution package for the PDF test. These are qualification tools and are not in the core wheel. The same hosted log confirms fonts-dejavu-core 2.37-8 was already installed. The following system-tool copyright inventory and generated-font notice evidence narrow the remaining rights review. The authorized laptop has ReportLab 4.1.0-4, fonts-dejavu-core 2.37-8, and poppler-utils 24.02.0-1ubuntu9.11, with distinct distribution copyright files; local evidence does not establish that every CI dependency or embedded font has been cleared.

## Exact system-tool distribution records

Retained the installed distribution copyright records for ReportLab
4.1.0-4, DejaVu 2.37-8 and Poppler utilities 24.02.0-1ubuntu9.11.
Their versions match the recorded hosted qualification environment.
The records include component-specific license terms; they are not
uniformly permissive.

The exact hosted LibreOffice version 4:24.2.7-0ubuntu0.24.04.7 was
retrieved for Writer, Calc, Impress, core and common as five distribution
packages without installing them. Package sizes, SHA-256 values against
local APT metadata, package names and versions all matched. Each
contains the identical 21,830-byte copyright record (SHA-256
`b4777b17031e763e0a0bd5684146a810040cad95ab4b098c84079e0708bfa974`).
The record identifies MPL-2.0 as the primary source license and
additional component terms including Apache, BSD, GPL, LGPL and
Creative Commons licenses. It also refers to separately supplied full
common-license texts. The host's installed Calc version differs;
this is exact archive inspection, not another runtime qualification.

See [system-tool-evidence.json](system-tool-evidence.json).
The retained records are evidence of the applicable terms, not proof
of every component's corresponding source or complete redistribution
compliance. These external qualification tools are not shipped in the
core wheel. Any combined installer or system image must be separately
reviewed, including applicable source, notices, license texts and
component obligations. Do not infer a distribution grant from output
interoperability tests. No third-party packages or copyright records
are republished by this checkpoint.

## Native binaries and generated PDF font evidence

All six exact native qualification wheels were retained with their original nine identified notice files. Each wheel and notice digest was rechecked against the prior inventory. Static ELF dynamic-table inspection using readelf -dW covered all 37 native members without importing, loading or executing any retrieved binary.

| Package | Native members |
|---|---:|
| cffi 2.1.1 | 1 |
| cryptography 51.0.0 | 1 |
| pydantic_core 2.50.5 | 1 |
| rpds-py 2026.9.1 | 1 |
| lxml 6.2.1 | 7 |
| pillow 13.0.0 | 26 |

The dynamic dependency inventory includes Pillow bundled shared libraries. Dynamic-table evidence cannot identify all statically linked components, establish complete source correspondence or waive third-party distribution obligations. No dependency wheel is bundled in the Documentor core wheel. Keep any future dependency redistribution blocked until applicable notices, source obligations and component provenance are reviewed.

The authorized laptop uses fonts-dejavu-core 2.37-8, the exact package version recorded by the hosted qualification log. The renderer FONT_NOTICE matches the full upstream font copyright, trademark and permission notice in the installed distribution copyright file after whitespace normalization. A disposable multilingual PDF rendered from the unchanged source had embedded regular and bold DejaVu Sans subsets, Unicode mappings and the complete notice in the PDF Subject metadata, independently verified by pdffonts and pdfinfo. The temporary document was removed. This is specific generated-output notice evidence; it does not cover altered PDFs, other font packages, all system tools or general redistribution clearance.

See [native-font-evidence.json](native-font-evidence.json) for exact wheel, ELF member, notice, font and synthetic PDF digests and the recorded dynamic dependencies.

## Optional dependency closure — CPython 3.12 Linux x86_64

Static closure validation from the exact previously audited qualification wheel bytes:
the presentation extra resolves to python-pptx 1.0.2, lxml 6.2.1,
Pillow 13.0.0, typing-extensions 4.16.0 and XlsxWriter 3.3.5.
The recovery extra resolves to cryptography 51.0.0, cffi 2.1.1 and
pycparser 3.12. Active Requires-Dist markers were evaluated for the
specified platform and Python 3.12.3; all discovered requirements matched
the exact locked versions. Wheel hashes were reverified. See
[optional-closure-evidence.json](optional-closure-evidence.json).
The subsequent isolated runtime qualification used the exact attested
Documentor 0.25.1 wheel (same digest as the core wheel above) and these
minimal pinned dependency sets in disposable CPython 3.12.3 virtual
environments inside network-isolated bubblewrap. Offline hash-pinned wheel
installation and pip check passed for both. The five structured Office
tests and ten encrypted history/rekey tests from the exact reviewed
source passed with zero skips or failures. The temporary environments
were removed. See [optional-runtime-evidence.json](optional-runtime-evidence.json).
This is selected Linux x86_64 runtime evidence, not complete release
acceptance or redistribution clearance.

The separate exact PyPI PDF fixture uses ReportLab 4.1.0 (matching the
previously qualified system upstream version), Pillow 13.0.0 (reused
audited wheel), and chardet 5.2.0 (explicit fixture selection for the
ReportLab dependency). All three artifact hashes, notice inventories and
active requirement constraints were verified. The exact attested core
wheel and pinned dependencies were installed offline in a disposable,
network-isolated namespace; pip check and three selected Unicode PDF
tests passed without skips. Because the unprivileged user namespace
maps actual host-root ownership to an unmapped UID, a read-only copy of
the independently verified DejaVu 2.37-8 fonts was used as an explicitly
synthetic namespace-owned fixture. Namespace root is mapped only to the
unprivileged host user; no host permissions or font trust checks changed.
The generated PDF contains both embedded subsets and the full notice,
and its SHA-256 matches the earlier system-package synthetic output.
See [pdf-extra-evidence.json](pdf-extra-evidence.json). All scratch and
font fixture files were removed. This is selected runtime qualification,
not additional host trust qualification or authorization to distribute
third-party dependencies. The two newly selected artifact versions are
test fixtures, not changes to runtime dependency declarations. The
laptop's default cryptography 41.0.7 remains below the declared minimum
43; do not silently upgrade host packages.

## Source provenance and distribution boundary

All 29 packaged Python source blobs in the reviewed UCLI tree match the
preserved original Documentor v0.25.1 release exactly. The scoped module
tree contained 76 regular UTF-8 files and no tracked native binaries or
font assets. The historical release has 27 commits with the GoreeCloud
author label; this is supporting history, not independent proof of
copyright ownership. See [source-rights-boundary.json](source-rights-boundary.json).

The exact core wheel includes the MIT license and the original DejaVu
font notice in the PDF renderer, but no bundled third-party dependency
wheel, native library or font binary. Optional dependencies are separate
distributions. The isolated PDF fixture uses chardet 5.2.0: its wheel
declares LGPL and contains the LGPL 2.1 license text. Do not extend the
core MIT grant to that dependency or infer redistribution clearance
from successful execution. Any proposed combined installer or dependency
bundle requires a separate reviewed inventory, applicable notices,
component/source correspondence and redistribution disposition before
distribution. System tools and fonts remain separately installed.

Seven exact version-specific upstream source distributions (six native
dependency packages and chardet) were obtained from official PyPI
metadata, SHA-256 checked and inspected as bounded archives without
extracting or executing their contents. Fourteen source notice members
and build manifest paths are inventoried in
[sdist-inventory.json](sdist-inventory.json). Source archive availability
does not prove the precise wheel build inputs, statically linked
component correspondence or complete distribution obligations. No
third-party source archives are included in this repository or release.

## Current protected-main artifact requalification

The README distribution-boundary clarification changed the wheel METADATA
and RECORD only. Independent comparison confirmed all 29 Python source
members, MIT license and dependency declarations remained unchanged.
The exact wheel SHA-256
`23d7d2b52f10b8ec53658e5549810d09ea65a59852c7a86ca432128dc7a0a6a3`
was retrieved from protected main 36a2458d5121fd141c828aed2f8026ccc06f1471,
run 47674749440, artifact 15998401864, and its exact workflow provenance
verified with Cosign. Offline installation, same-version replacement,
byte-exact managed document restore, uninstall preservation and
reinstall/readback passed in a disposable environment.

All three selected optional runtime suites were rerun against this exact
wheel: presentation 5/5, encrypted recovery 10/10, PDF 3/3. The retained
hash-pinned dependency wheels were reused without upgrades. UCLI manifest
verification passed on all 21 input files before and after execution.
The PDF test used the previously qualified synthetic namespace font
fixture, preserved the embedded license notice and font subsets, and
reproduced the previous synthetic PDF digest exactly. No host package,
permission or production document was changed.

See [current-artifact-runtime.json](current-artifact-runtime.json) for the
digest-bound test receipt. This does not qualify a future artifact with a
different digest, waive owner release acceptance or establish complete
third-party redistribution rights.

## Remaining acceptance gates

- Complete native and statically linked component rights review for cffi, cryptography, pydantic_core, rpds-py, lxml and Pillow. Exact wheels, dynamic dependency inventories and version-specific source archives are preserved; exact binary-to-source correspondence and all applicable obligations remain review-dependent.
- Complete system-tool and native component rights review. All three selected optional runtime suites passed in isolated pinned Linux environments; other platforms and broader acceptance remain separate gates. The specific DejaVu 2.37-8 generated-output notice and embedding checks passed; other font or output changes require separate review. Do not assume a permissive package-level declaration covers all contents.
- Confirm source and asset provenance, complete rights and notice disposition, artifact digest binding, and existing release acceptance requirements. Keep #5 open.
- No new runtime dependency, feature, installation, release, signing or production change is introduced by this checkpoint.
