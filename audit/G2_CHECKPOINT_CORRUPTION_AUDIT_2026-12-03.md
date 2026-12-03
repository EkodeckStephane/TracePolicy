# G2 checkpoint corruption audit — 3 December 2026

## Scope and observed gap

`JournalCoordinator.restore()` replayed checkpoint content but assumed the top-level object and nested records were well-formed. Truncated JSON and malformed checkpoint structures could escape as parser or Python implementation exceptions; schema 1 also had no integrity check for accidental byte corruption.

## Changes

- Checkpoint writes now use schema 2 and include a SHA-256 checksum over canonical JSON.
- Strictly validated schema-1 checkpoints remain readable for the archived distributed campaign; a subsequent checkpoint write upgrades them to schema 2. Schema 1 has no checksum, so semantically valid tampering in a legacy file cannot be detected.
- Restore rejects unreadable/invalid JSON, missing or extra fields, unsupported schemas, checksum mismatch, malformed source/record/watermark state, duplicate record identities, policy-fingerprint mismatch, and unknown closed sources with `IngestionError`.
- Restored records and watermark fences are still replayed through the coordinator, preserving the evaluator as the semantic authority.
The schema-2 checksum detects accidental corruption and is not an authentication mechanism: a party able to edit the checkpoint can recompute it. Atomic replacement is retained, but power-loss durability, directory synchronization, and crash recovery remain unverified.

## Verification

- `python -m pytest -q tests/test_revision_distributed.py`: 40 passed.
- `python -m pytest -q`: 208 passed.
- New cases cover truncated JSON, checksum mismatch, legacy schema-1 restoration/upgrading, re-signed unsupported schemas, malformed records, unexpected watermark sources, and unknown closed sources.
- `git diff --check`: clean.
- The archived distributed campaign `run07` restores from its schema-1 checkpoint and reproduces its recorded controller decisions.
- Frozen publication manifest v19 verifies 150 files with zero mismatches.

## Disposition

Exact-commit workflow `47040811075` passed the full suite, semantic checker, ablations, and manifest checks, then exposed the schema-1 compatibility requirement in its final archived-campaign verifier. Schema-1 restore support was added and the archived `run07` replay now passes locally, with controller decisions reproduced. The follow-up exact-commit CI run remains pending.

This closes the bounded malformed-checkpoint recovery case for schema 2 and preserves strict replay validation for legacy schema 1. It does not prove tamper resistance for schema 1 or 2, crash consistency, or the remaining theorem-to-code and public-API obligations. **G2 remains NOT VERIFIED.**
