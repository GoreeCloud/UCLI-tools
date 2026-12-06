# Incident lifecycle validation (development)

Use the existing private operational record as the authority. This optional
structured JSON representation helps detect missing or out-of-order steps.
It does not replace the canonical documentation, prove evidence authenticity,
redact sensitive data, execute commands, perform fixes, or synchronize records.

    python3 -B -m ucli incident validate PRIVATE_RECORD.json

Exit 0 means the record satisfies the version-1 schema and lifecycle checks.
Exit 1 means it was refused or invalid; stdout contains a bounded JSON status
or a fixed reason code, without echoing file paths, field values or contents.
`recorded_status` describes the supplied record, not actual runtime state.
Use a private, owner-controlled, quiescent directory with trusted parents;
keep secrets, family data, raw logs and credential-bearing arguments out of
records. This is not a secret scanner or an ACL/security audit. The validator
reads at most 64 KiB, accepts 1–64 events and at most 2048 characters per
narrative field, rejects duplicate/unknown keys, final symlinks and reparse
points, and never follows references embedded in records.

## Closed schema version 1

Root: `schema_version` (integer 1), `reference` (1–96 uppercase letters,
digits, dot, underscore or hyphen, starting with a letter/digit), `tool`,
`version`, `host`, `context` (nonempty strings; use explicit "unknown" when
unverified), and `events` (array). Each event has `kind`, `at` (RFC 3339
timestamp with known offset, second precision or up to six fractional
digits; chronological UTC order), and exactly the fields below.

| Kind | Fields |
| --- | --- |
| observed | command, expected, actual, exit_code (integer or null), impact, risk |
| diagnosis | detail, confidence (confirmed/hypothesis), evidence |
| remediation | detail, mode (fix/workaround), rollback |
| validation | original_operation (pass/fail), regression (pass/fail/not-applicable), evidence |
| resolution | status (blocked/workaround-validated/fixed-and-verified), detail, prevention, follow_up |

Risk values: read-only, state-changing, privileged, destructive,
network-facing, unknown. Exit codes may be -2147483648 through 4294967295
or null when unknown. All other fields are nonblank strings; control,
format and surrogate characters are rejected except newline and tab.

Start with exactly one observed event before any remediation. Diagnosis
must precede every remediation attempt; validation follows remediation.
Repeated validation replaces the earlier outcome, and new diagnosis
invalidates the previous attempt. A final fixed-and-verified resolution
requires confirmed diagnosis, fix mode, original operation pass and
regression pass or explicitly justified not-applicable. A validated
workaround requires workaround mode and passing validation; permanent
remediation remains a separate follow-up. A blocked resolution may
follow observation or investigation. Record actual evidence and explain
why a regression is not applicable; structural checks cannot verify these
claims. A resolution is terminal in this schema; subsequent work should
use a linked record, retaining history. An incomplete observed or
investigating record is valid.

Synthetic minimal open example (no real operational data):

```json
{
  "schema_version": 1,
  "reference": "EXAMPLE-01",
  "tool": "example",
  "version": "unknown",
  "host": "example-host",
  "context": "synthetic fixture",
  "events": [{
    "kind": "observed",
    "at": "2026-12-06T12:00:00Z",
    "command": "example --check",
    "expected": "exit 0",
    "actual": "exit 1",
    "exit_code": 1,
    "impact": "fixture only",
    "risk": "read-only"
  }]
}
```

For optional local-only private record retention see [incident retention](INCIDENT-RETENTION.md).

For opt-in automatic failure observation see [incident observation](INCIDENT-OBSERVATION.md).

For non-overwriting follow-up snapshots see [incident extension](INCIDENT-EXTENSION.md).

For independently anchored snapshot verification see [incident lineage](INCIDENT-LINEAGE.md).

## Mesh boundary and release gates

The capability registry declares `ucli.incident.validate` as local-read and
required-unqualified. No production or remote execution permission. The
proposed future Mesh interface is a fixed synthetic status-only check,
without caller-provided filesystem paths or incident content. Its actual
adapter, authorization, deny/malformed/outage/recovery tests and operational
acceptance remain pending in the owning Mesh repository. Do not publish
private records or expose them through a public or remote interface.
