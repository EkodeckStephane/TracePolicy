# Continuation addendum R — 29 November 2026

## Remote snapshot and CI

The designated branch `revision/cose-2026-review` points to `f1df58b95ef017f647a9ded37ce2c5580fe46365`, which adds the direct implementation mapping for the peer-reviewed Gössler et al. discrete-event explanation work. GitHub Actions run `46244820124` completed successfully. The workflow passed the test suite, independent semantics model checker, frozen-protocol and evidence checks, LIME sensitivity reproduction, joint and union ablations, composability-family verification, policy-differential verification, generic AXp baseline, and distributed VPS campaign verifier.

This CI result confirms those checks on the committed snapshot. It does not establish scientific novelty, external generalization, analyst utility, or journal eligibility. The reviewed code interface gives a more concrete mapping of the baseline but cannot settle the theory-level collision because full formal definitions and proofs remain unavailable in the inspected publisher material.

## Current gates and next work

- **NO-GO remains in force.** G1/G3/G4 are NOT VERIFIED; the restricted monotone-DNF family is formally checked, while its novelty and operational importance remain unestablished.
- The expanded Docker sample has 335/335 sufficient separate-core unions. The counterexample family establishes that universal composability is false in a bounded policy class, not that failures are frequent in deployed systems.
- G8 remains NOT VERIFIED: the two prespecified LID-DS scenario archives are not available in the current execution environment. The evaluator is hard-coded to CVE-2020-23839 and needs verified parameterization before any cross-scenario run.
- G9 remains NOT VERIFIED: the paired version-change pilot maps to generic minimal hitting sets, and the pinned external replay found no old/new decision change in its four attached-positive examples.
- G15 remains NOT VERIFIED until an editorial determination resolves whether the current AI/ML moratorium applies to this manuscript's substantive KernelSHAP/LIME comparison.

Next scientific work should prioritize a fair, same-task baseline comparison and an independently selected policy-version benchmark with decision-changing traces. Any external holdout must be frozen before policy or scenario inspection. If no policy-specific capability or independent diagnostic value emerges beyond generic AXp/change-impact methods, the contribution and target venue must be reconsidered rather than promoted to GO.

## Evidence

- [Direct mapping of Gössler et al. and its linked implementation](DIRECT_BASELINE_MAPPING_GOSSLER_DES_2026.md)
- [Restricted composability-family characterization](COMPOSABILITY_CLASS_CHARACTERIZATION_2026-11-28.md)
- [Structured gate status](FINAL_SCIENTIFIC_GATE_STATUS.json)
- CI: `https://github.com/EkodeckStephane/TracePolicy/actions/runs/46244820124`

