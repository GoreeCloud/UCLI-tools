# FlowEngine — offline workflow review

Development candidate: `python3 -B -m ucli workflow review PATH EXPECTED_SHA256`.

Review an independently digest-bound, UTF-8 JSON file in a trusted local
static tree. Exact schema version 1; one to 64 stages, at most eight
dependencies per stage and 64 KiB input. Example:

```json
{"schema_version":1,"stages":[
  {"id":"inventory","capability":"ucli.capability.summary","depends_on":[]},
  {"id":"gaps","capability":"ucli.capability.gaps","depends_on":["inventory"]}
]}
```

Only four explicitly reviewed, no-argument public-metadata capability IDs
are admitted for structural review: capability.list, capability.gaps,
capability.summary, crypto.inventory (all prefixed ucli.). They must still
match the current registry. No command text, arguments, arbitrary plugin,
module, mutation, retries or scheduler. Unknown or duplicate keys/IDs,
missing dependencies, cycles, reparse points, symlinks, oversize or
digest mismatch are rejected. Output contains sorted dependency waves
and counts, stage identifiers and admitted capability IDs; no file path
or raw input. Keep digest and identifiers private if appropriate.

Exit 0 means structurally valid only; 1 means refusal. Waves are a
deterministic topological grouping, not an execution schedule. No stage
dispatch, process, network, write, authorization or remote grant.
Not a proof of runtime health, safe execution or permission. No
atomic/hostile-path guarantee. Actual execution, recovery, stage receipts,
Identity/Wardveil/GoreeShield/Open Sync integration and Mesh qualification
require separate review. No installation or release implied.
