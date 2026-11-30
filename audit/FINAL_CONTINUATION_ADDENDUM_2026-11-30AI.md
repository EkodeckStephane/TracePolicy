# Continuation addendum — certificate validator implementation

Added `verify_explanation_certificate` to validate more than context binding. It checks the factual target, exact sufficiency over the declared domain, selected-unit uniqueness and universe size, complete witness coverage, and that each deletion witness fixes the remaining core while changing the target class.

Local evidence: **26 focused tests passed; 75 full-suite tests passed; frozen-publication manifest: 75/75 with zero mismatches.** The altered-witness, missing-witness, wrong-target, altered-trace, changed-policy-content, and altered-horizon cases are rejected. The validator uses the production reference evaluator; the independent model checker remains separate evidence and has passed in CI on `68ab9dee57c46db8797fafa2931b8c9247b4148d` (run `46386148846`).

The validator change is not yet committed or CI-verified. It strengthens implementation evidence but does not close the broader theorem-to-API audit or establish novelty, generalization, or operational utility. G2 remains **NOT VERIFIED** and the global decision remains **NO-GO**.
