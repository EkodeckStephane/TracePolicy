# Continuation addendum — 29 November 2026

## Explanation certificate binding

The explanation API now binds a serialized certificate to SHA-256 fingerprints of the full policy contents and the exact explanation context (trace, horizon, domain mode, schema, and initial-state contract). Reloading validates the schema and witness values; a separate binding verifier checks policy version, selected units, and both fingerprints.

## Evidence in this worktree

- Focused explanation tests: 34 passed.
- Full local suite: 75 passed.
- Independent semantic model check: 94,160 policy/trace pairs, 1,401,136 retention masks, and 71,752 certified alerts; the oracle uses a separate evaluator implementation.
- Frozen-publication verification: 75 files, zero mismatches.
- Revision-evidence verification: 1,320 Docker witnesses, 896 chronological witnesses, and 60 live witnesses checked independently.
- Dependency check and whitespace check: passed.
- Prior active publication manifest preserved; updated manifest includes the modified implementation, regression test, and model-check output.

The new test round-trips a certificate through JSON and checks each deletion witness against an independent intervention table. It also rejects binding to a changed trace, policy content under the same policy version, or horizon.

## Gate assessment

This verifies the local implementation path and finite model-check scope. It does not close the full theorem-to-API audit, prove protection against every mutation route, or establish scientific novelty. G2 remains **NOT VERIFIED** pending CI on the exact commit and the remaining formal/API audit. G1 and G3 remain **NOT VERIFIED**; G8/G9/G10 and the other previously open gates remain unchanged. The overall decision remains **NO-GO**.

The change is not yet committed or remotely verified at the time of this addendum. The source of record is the working tree on `revision/cose-2026-review`, based on commit `105192007ac03c06de750b94ce88f155fca7f633`.
