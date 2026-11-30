# Continuation addendum — cross-platform artifact hash correction

GitHub Actions for commit `9ff761a7897259e893cd207a4180021d15b02cce` passed the full test suite and independent semantic model checker, then failed the frozen-publication verifier on exactly one file: `audit/independent_semantics_modelcheck_certificate_binding_2026-11-29.json`. The JSON content was identical; Windows had stored CRLF bytes while the Linux runner checked the committed LF bytes, so the recorded SHA-256 differed.

The artifact is now marked `-text` in `.gitattributes`, preserving its byte identity across checkout platforms. Local verification again reports 75 manifested files with zero mismatches. The previous manifest entry remains byte-accurate. This correction is staged for a follow-up commit and CI rerun; until that run passes, the remote snapshot is **not CI-verified**.

The tests and finite semantic checker already passed on the previous commit, but the workflow as a whole failed. G2 remains **NOT VERIFIED**; novelty, external validation, and the other open scientific gates remain unchanged. Overall decision: **NO-GO**.
