# Full retrospective cohort of paired policy-difference certificates

## Question and scope

This extension characterizes every frozen Docker operation-window pair whose alert decision changes under one of the three previously defined edits. It tests whether the three first-difference examples describe the certificate structure across this finite corpus. The corpus is the same retrospective 30-stream local-lab benchmark and one hand-authored policy. Inclusion is conditional on a changed decision. Counts are operation-window pairs; overlapping windows and windows affected by multiple edits are not independent observations.

The target is the ordered pair `(old-policy decision, updated-policy decision)`. Event positions are neutralized identically in both branches. A final edit bit controls whether the updated branch uses the changed policy or reverts to the old policy. For each observed changed-decision pair, exhaustive enumeration finds every subset-minimal factual coordinate set that preserves that exact pair under every completion of unretained coordinates.

## Frozen protocol and invalidated first run

The first run was preserved but invalidated after audit found that the report described every case as a five-event, 64-assignment domain, while startup windows can contain fewer than five available events. The implementation had enumerated their actual shorter domains. No first-run measurements are used below. The error and preserved files are documented in `results/revision/policy_evolution_differential_full_v1/INVALIDATION_NOTE.md`.

The corrected analysis specification uses the available suffix length `n=min(5,index+1)` and exactly `2^(n+1)` assignments. Because the first run's outputs had already been inspected, the corrected version 2 analysis is post hoc and exploratory, not a confirmatory preregistration. The specification is `audit/PAIRED_DIFFERENTIAL_FULL_COHORT_PROTOCOL_V2_2026-11-30.md`; case-level records and hashes are under `results/revision/policy_evolution_differential_full_v2/`.

## Results

| Prespecified policy edit | Changed operation-window pairs | Available window lengths | Minimal certificates | Certificate size (events + edit) | Current event retained |
|---|---:|---|---:|---:|---:|
| Brute-force threshold 4 → 3 | 604 | 598 length-5; 4 length-4; 2 length-3 | 604; one per pair | 4 throughout (3 events + edit) | 604/604 |
| Brute-force threshold 4 → 5 | 693 | 691 length-5; 2 length-4 | 693; one per pair | 5 throughout (4 events + edit) | 693/693 |
| Remove `D_ADMIN` | 179 | 175 length-5; 2 length-3; 1 length-2; 1 length-1 | 179; one per pair | 2 throughout (1 event + edit) | 179/179 |
| **Total operation-window pairs** | **1,476** | **1,464 length-5; 6 length-4; 3 length-3; 2 length-2; 1 length-1** | **1,476** | **2–5; median 4** | **1,476/1,476** |

All 1,476 certificates retain the policy-edit coordinate. They use fewer than all available event positions in 1,471 cases (99.66%); the five exceptions are exactly the startup windows whose available events are all required by their certificate. Every certificate retains the current event position. Each operation-window pair has exactly one minimal certificate in this corpus.

The certificates have a simple structural form that follows the edited policy predicates: tightening the brute-force threshold retains the three relevant failure positions and the current event; relaxing it retains four failure positions including the current event; removing the admin deny rule retains the current event. The edit coordinate is necessary by construction: neutralizing the edit makes the new branch equal the old branch, which cannot preserve the factual unequal decision pair. This is a consistency consequence of the target semantics, not a novel theorem.

## Verification

The corrected exploratory run matched the previously archived changed-window counts (604, 693, and 179). The separate exhaustive verifier reconstructed all operation-window identities, actual window widths, factual pairs, complete minimal families, and aggregate metrics. It checked all 1,476 certificates and all 6,239 one-coordinate deletion witnesses. Input and source hashes match the run manifest. The verifier uses the same reference policy evaluator and policy-update constructor, while separately reconstructing the scan, Boolean tables, minimal families, witnesses, and summary aggregates; it is not an independent implementation of policy semantics.

Commands:

```text
python experiments/revision_policy_differential_full_cohort_v2.py
python experiments/verify_policy_differential_full_cohort_v2.py
```

Machine-readable outputs:

- `results/revision/policy_evolution_differential_full_v2/summary.json`
- `results/revision/policy_evolution_differential_full_v2/paired_explanations.json`
- `results/revision/policy_evolution_differential_full_v2/independent_verification.json`
- `results/revision/policy_evolution_differential_full_v2/protocol_manifest.json`

## Scientific interpretation

This post hoc exploratory analysis expands exact evidence from three selected examples to the complete set of decision-changing windows for the same three edits and frozen corpus. It shows that the paired certificates are stable and compact under this evaluator. The resulting object remains a minimal sufficient explanation over an induced Boolean decision function, representable as a generic multi-class AXp. The output also tracks the edited coordinate and events needed to retain the observed contrast; direct baseline and analyst-task evidence of added diagnostic utility remain outstanding.

This retrospective cohort does not establish external generalization, update prevalence, causal attribution, a distinct explanation principle, or superiority to semantic policy-differencing methods. **G1 and G9 remain NOT VERIFIED; R1.18 remains OPEN; overall decision NO-GO.** The result is retained as an internal audit finding and is not integrated as a novelty or generalization claim in the manuscript.
