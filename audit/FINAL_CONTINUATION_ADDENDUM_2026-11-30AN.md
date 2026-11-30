# Continuation addendum — full retrospective paired-certificate cohort

## Work completed

The initial full-cohort attempt is preserved and explicitly invalidated because its description assumed 64 assignments for every window, while startup windows can contain fewer than five available events. Its generated calculation used the actual available positions, but its specification and aggregate assignment-count label did not. The corrected analysis specification is post hoc and exploratory: the first output had already been inspected, so this is not a confirmatory preregistration. The invalidation note is in `results/revision/policy_evolution_differential_full_v1/INVALIDATION_NOTE.md`.

The corrected version 2 uses each available suffix length `n=min(5,index+1)` and enumerates exactly `2^(n+1)` assignments. It covers all 1,476 operation-window pairs whose decisions change under the three previously specified Docker policy edits: 604 tightening, 693 relaxing, and 179 admin-rule removal.

## Verified results

- The 1,476 operation-window pairs have exactly one inclusion-minimal paired certificate each.
- Every certificate includes the edit coordinate and the current event position.
- Certificate cardinalities are 4 for tightening (three event positions plus the edit), 5 for relaxing (four event positions plus the edit), and 2 for rule removal (one event position plus the edit).
- Of the 1,476 certificates, 1,471 retain fewer than all available event positions; the other five are startup windows where the available events are all required.
- The independent exhaustive verifier checked all 1,476 complete minimal families and all 6,239 deletion witnesses. It separately reconstructed the cohort, actual window widths, truth tables, complete families, witnesses, and summary metrics.
- The verifier shares the production reference policy evaluator and update constructor. It independently checks enumeration and certificates, not the underlying policy semantics.

The edit-coordinate invariant follows from the target construction: when the edit is neutralized, the updated branch reverts to the old policy, so the factual unequal decision pair cannot be preserved. The results characterize the same retrospective policy and corpus; they do not establish a new explanation principle, external generalization, update prevalence, or analyst utility. The ordered-pair object is representable as a generic AXp. G1, G3, and G9 remain **NOT VERIFIED**; R1.18 remains **OPEN**; overall **NO-GO**.

## Reproduction and status

The protocol, case-level output, summary, input hashes, and verifier report are in `audit/PAIRED_DIFFERENTIAL_FULL_COHORT_PROTOCOL_V2_2026-11-30.md` and `results/revision/policy_evolution_differential_full_v2/`. Local commands completed successfully on 30 November 2026. Exact-commit GitHub CI has not yet verified this addition.
