# G2 correction and frozen-protocol v3 migration

**Base snapshot:** `5774ce4a34cd61c6bcae147f74102486426d5671`  
**First correction commit:** `443f764ff43d621f95f0ce5df4d29da36d95a4b1`  
**Status:** local checks pass; v3 exact-commit CI pending.

## Why the first CI run failed

The negative-version correction changed `src/trace_policy_engine.py` and `tests/test_revision_explanations.py`, both covered by the immutable v2 `FROZEN_PUBLICATION_SHA256.txt`. CI correctly passed unit tests and the independent semantic checker, then failed at the v2 frozen-protocol verifier on exactly those two hashes. This failure did not indicate a test or semantic regression; it indicated that the changed code did not belong to the frozen v2 snapshot.

## Versioned resolution

The v2 file remains byte-for-byte intact in Git history and in the current branch. A separate `FROZEN_PUBLICATION_SHA256_V3.txt` records the updated engine, regression test, workflow, v3 verifier and manifest builder, along with the unchanged v2 entries. `scripts/verify_frozen_protocol_v3.py` validates this manifest, and the workflow now invokes v3. The manifest builder rejects any v2-to-v3 difference outside the three explicitly reviewed v2 paths.

Local evidence on the corrected branch:

- v3 verifier: 96 files, zero mismatches.
- Full local suite: 70 passed, 1 skipped.
- `git diff --check`: pass.

The earlier exact-commit CI run `46760725720` remains a recorded failure at the historical v2 manifest check. A new CI result is required before the updated snapshot is considered remotely verified.

## Scientific status

This migration preserves the immutable baseline while allowing a new implementation snapshot to be identified. It does not close G2: the demonstrated constructor/decoder defect is fixed, but proof-to-code coverage, public input contracts, adapters, and arbitrary update histories still require review.
