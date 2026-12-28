# Dev Tools static contract review

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| External document version | 1.0.0 |
| Last edited | 2026-12-28T19:42:56+00:00 |

Development source. Review a locally obtained and independently reviewed Dev Tools discovery envelope using:

    python3 -B -m ucli capability review-dev-tools CONTRACT_JSON EXPECTED_SHA256

The expected digest must come from an independent trusted review, not an untrusted accompanying claim. The bounded file reader reuses the capability-gap review implementation: regular file, no symlink/reparse point, identity and size checks, 256 KiB input ceiling, strict UTF-8/JSON, duplicate-key rejection and exact SHA-256. The consumer accepts only the currently reviewed schema and four ordered tool descriptors, exact limits and explicit false remote/production flags. No file contents, path or unknown identifier is emitted. Exit 0 means metadata compatible, exit 1 means refused; no automatic fallback, network, subprocess or Dev Tools execution. An envelope cannot prove source provenance, installed state, runtime behavior or authorization. Any schema expansion needs reviewed consumer changes. Mesh integration is required but unqualified. Do not use this result as admission to run tools. The owning provider is [GoreeCloud/dev-tools](https://github.com/GoreeCloud/dev-tools); UCLI does not duplicate its transformations.
