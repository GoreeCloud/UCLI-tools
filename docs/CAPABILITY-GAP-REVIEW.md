# First-party capability-gap review (development candidate)

The existing capability inventory and **capability gaps** describe UCLI/Mesh
qualification gaps, not actual product feature coverage. This separate local
review checks the structure and completeness of explicitly supplied first-party
product gap records. It does not discover installed products or missing features,
query providers, create issues or tasks, or verify evidence or referenced work.

Use a private, owner-controlled, quiescent local file and an independently reviewed
SHA-256 digest. Do not provide credentials, private family data, untrusted
concurrently modified paths, or secret-bearing URLs. File paths and digests in
command arguments may be visible to shell history, process inspection and logs.

    python3 -B -m ucli capability review-gaps PRIVATE_JSON REVIEWED_SHA256

Input is UTF-8 JSON, 1 byte to 256 KiB, schema version 1, at most 128 records,
duplicate JSON keys rejected. Every row has exactly the following fields.
This example is synthetic and does not identify an actual issue or project.

~~~json
{
  "schema_version": 1,
  "gaps": [
    {
      "gap_id": "GC-EXAMPLE-01",
      "owner": "Example product",
      "requirement": "Export a synthetic item",
      "impact": "Example workflow unavailable",
      "evidence": ["Example test observation"],
      "acceptance": ["Example export fixture matches expected data"],
      "dependencies": [],
      "status": "in-progress",
      "work_refs": ["github:GoreeCloud/example#1"],
      "blocker": null,
      "fallback": {
        "tier": "self-hosted-open-source",
        "reason": "Example continuity requirement",
        "review_trigger": "Verify replacement and review migration"
      },
      "completion_evidence": [],
      "mips": {
        "ui": "pending",
        "mesh": "pending",
        "identity": "pending",
        "open-sync": "pending",
        "wardveil": "pending",
        "goreeshield": "pending"
      }
    }
  ]
}
~~~

- Gap IDs begin GC- and use uppercase ASCII letters, digits and single hyphens.
  They are unique within the file. Exact case-insensitive owner/requirement
  duplicates are also flagged; this is not semantic duplicate discovery.
- Text fields are nonempty, printable, trimmed, at most 512 characters.
  Lists contain at most eight distinct strings; evidence and acceptance are
  required. Keep supporting details in authorized private records.
- Status is open, in-progress, blocked or verified. Work references use
  github:GoreeCloud/repository#number, commit:GoreeCloud/repository@40-lowercase-hex,
  vikunja:number, or plane:PROJECT-123. These are syntax checks only.
  Empty work references produce remediation-untracked, including a genuinely
  blocked item; record the blocker rather than inventing work.
- Fallback is null or an object with tier (self-hosted-open-source, open-source
  or proprietary), reason and review_trigger. A qualified fallback is not an
  approval to replace a working service.
- Every row records all six MIPS dispositions (pending, not-applicable,
  evidence-recorded). Retain rationale and supporting evidence in the record;
  this tool cannot verify applicability, integration or authorization.
- Verified status requires completion evidence, no outstanding blocker,
  tracked work and no pending MIPS review. This is a completeness check,
  not an assertion that the recorded completion is true.
- Exit 0 means structural and listed completeness checks passed; an empty
  inventory is also structurally valid and proves no coverage. Exit 1 means
  findings or rejected input. Output contains fixed codes, one-based row
  positions, counts of claimed statuses and explicit false verification and
  authorization flags, not input paths, identifiers, text or reference values.
  Row positions and counts may themselves be private; keep output local.

The reader reuses UCLI regular-file and descriptor checks, rejects final links,
reparse points, special files, changed snapshots and digest mismatches. It does
not provide a hostile-parent-directory sandbox or authenticate who approved
the digest. No network, subprocess, writes or new dependencies. No task
registration, closure, approval, deployment or remote execution is performed.

## Mesh qualification boundary

Registry ID ucli.capability.review-gaps is local-read, development-qualified
only for fixed synthetic status/time projection through [Mesh PR #165](https://github.com/GoreeCloud/mesh/pull/165).
Protected Mesh merge 34a989e3e13ce8238a93faf69e9f20d90c6771de pins the exact
protected UCLI source 29ed1cd935a24b762be2092d37a79254e921ae23. All six focused
contract tests, actual-source smoke, four required PR checks and all four
post-merge workflows passed; synthetic workflow run 48220594656 verified the
actual protected UCLI fixture. The local command still accepts only an explicitly
selected local record and digest. Its arguments are never remote inputs. The
contract exposes no private records, raw receipts, provider references, paths,
digests, arbitrary commands, live authorization or production execution.
Real provider verification and access require separate owner-controlled scope
and qualification. Registry metadata is not runtime authorization.

For the separate, offline comparison of scoped provider observations, see
[reference evidence review](REFERENCE-EVIDENCE-REVIEW.md). Neither command
authenticates providers or verifies completion claims.
