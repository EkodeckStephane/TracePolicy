# Continuation addendum — semantic certificate validation

The serialization API previously checked that a certificate was bound to the supplied policy and explanation context. It now also exposes `verify_explanation_certificate`, which checks factual target agreement, exact universal sufficiency, declared-domain size, complete witness coverage, and each witness's release-and-differing-class conditions.

The focused tests passed (26), the full local suite passed (75), and the frozen-publication manifest verifies 75 files with zero mismatches. The semantic validator uses the production reference evaluator; independent implementation evidence continues to come from the separately coded finite model checker, which passed in CI on commit `68ab9dee57c46db8797fafa2931b8c9247b4148d` (run `46386148846`).

The new validator and tests are local, uncommitted work at this addendum's creation. G2 remains **NOT VERIFIED** until the exact commit passes CI and the broader theorem/API audit is complete. G1/G3 and external/operational gates remain open. Overall decision: **NO-GO**.
