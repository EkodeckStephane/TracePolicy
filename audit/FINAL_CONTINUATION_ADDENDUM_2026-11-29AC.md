# Pair-composition invariant — 29 November 2026

## Result

For the finite Cartesian intervention domains used by TracePolicy, with disjoint event/rule coordinates, a shared factual assignment, and exact universal sufficiency, the union of an inclusion-minimal event-only explanation and an inclusion-minimal rule-only explanation is jointly sufficient **if and only if** the union is an inclusion-minimal joint explanation.

The proof selects a minimal jointly sufficient subset of a sufficient union. Its event projection must be event-only sufficient when rules are fixed to fact; event-only minimality therefore forces that projection to equal the original event core. The symmetric argument forces equality on rules. The result does not assume monotonicity of the target-class function.

## Verification

- Exhaustive test across all 32,768 four-coordinate Boolean functions with a positive factual assignment; every event-core/rule-core pair checked: `tests/test_composability_partition_theorem.py`.
- The constructed crossed-pair semantic witness checked against the independent complete intervention-table routine: `tests/test_joint_union_ablation.py`.
- Full local suite: **66 passed, 1 skipped**.
- Existing empirical workload evidence remains 335/335 separated-core unions sufficient in 239 retrospectively sampled Docker cases; all 11 unions on the nine fixtures were sufficient. The crossed-pair witness still has two sufficient matched pairs and two insufficient crossed pairs.

## Scientific interpretation

This is a generic sufficient-reason/AXp-level invariant, not a TracePolicy novelty claim. It closes the pair-composition/minimality question for the declared finite semantics and yields a useful consistency check: a sufficient union of exact separated minimal cores cannot be non-minimal. It does not predict which pair will compose without reference to the joint-core family, establish operational prevalence, provide independent generalization, or demonstrate analyst utility.

**Gate update:** G4 is **PASS** for this exact characterization and scope. G1 and G3 remain **NOT VERIFIED**, and the overall decision remains **NO-GO**.

## Source for the established explanation notion

- [Most General Explanations of Tree Ensembles, IJCAI 2025](https://www.ijcai.org/proceedings/2025/0608.pdf) defines AXps as subset-minimal sufficient feature sets; the proposition above is proved here for the event/rule partition and TracePolicy's completion semantics.
