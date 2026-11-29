# LID-DS scenario portability implementation — 29 November 2026

## Objective

Prepare the frozen LID-DS evaluation pipeline to evaluate a second manifest-identified scenario while preserving the existing CVE-2020-23839 default.

## Changes made

- `experiments/revision_lidds_evaluation.py` now takes the scenario name from the integrity manifest for training, validation, test prediction, and label scoring. It checks that the scenario and source hash remain consistent through the freeze/evaluate/labels/verify stages and rejects empty training, validation, or test partitions.
- `experiments/revision_lidds_outer_archive_audit.py` now infers a unique scenario root or accepts `--scenario`; it rejects ambiguous roots and an explicit name that differs from the archive root.
- Added two synthetic regression tests covering scenario isolation, root inference, and mismatch rejection.
- Updated the two corresponding entries in `FROZEN_PUBLICATION_SHA256.txt` after the code changes.

## Verification performed

- Targeted tests: 2 passed.
- Full local test suite: passed.
- `scripts/verify_frozen_protocol_v2.py`: 74 protocol files, zero mismatches.
- `scripts/verify_revision_evidence.py`: passed its frozen Docker, chronological, and live artifact checks.
- `git diff --check`: passed; Git reported only expected line-ending normalization warnings.
- Existing CI run `46249963002` completed successfully on prior commit `42d552ab7db48e4071182e48aa50ce95898a3068`; it does not include this new change.

## Scientific interpretation and remaining work

These are code-path checks using synthetic ZIP fixtures. No second LID-DS archive was available in this execution environment, so no new scenario has been acquired, integrity-audited, frozen, evaluated, or scored. The reported historical CVE-2020-23839 results remain the only dataset evaluation and are not evidence of cross-scenario generalization. G8 remains NOT VERIFIED; G11/G12 also remain open until the changed snapshot is committed and its remote CI and artifact provenance are checked.

Overall decision: **NO-GO**.
