# G2 checkpoint corruption audit — 3 December 2026

## Scope and observed gap

`JournalCoordinator.restore()` replayed checkpoint content but assumed the top-level object and nested records were well-formed. Truncated JSON and malformed checkpoint structures could escape as parser or Python implementation exceptions; schema 1 also had no integrity check for accidental byte corruption.

## Changes

- Checkpoint writes now use schema 2 and include a SHA-256 checksum over canonical JSON.
- Restore rejects unreadable/invalid JSON, missing or extra fields, unsupported schemas, checksum mismatch, malformed source/record/watermark state, duplicate record identities, policy-fingerprint mismatch, and unknown closed sources with `IngestionError`.
- Restored records and watermark fences are still replayed through the coordinator, preserving the evaluator as the semantic authority.
- Schema-1 checkpoints are rejected explicitly. No implicit migration is attempted because the old format has no checksum.

The checksum detects accidental corruption and is not an authentication mechanism: a party able to edit the checkpoint can recompute it. Atomic replacement is retained, but power-loss durability, directory synchronization, and crash recovery remain unverified.

## Verification

- `python -m pytest -q tests/test_revision_distributed.py`: 40 passed.
- `python -m pytest -q`: 208 passed.
- New cases cover truncated JSON, checksum mismatch, re-signed unsupported schemas, malformed records, unexpected watermark sources, and unknown closed sources.
- `git diff --check`: clean.
- Frozen publication manifest v18 verifies 148 files with zero mismatches.

## Disposition

This closes the bounded malformed-checkpoint recovery case for schema 2. It does not prove tamper resistance, crash consistency, compatibility migration, or the remaining theorem-to-code and public-API obligations. **G2 remains NOT VERIFIED.**
