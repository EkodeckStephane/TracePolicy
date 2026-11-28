# Continuation addendum — 28 November 2026M

## Direct comparison with Gössler et al. (2026)

The current manuscript source and formal definition were examined against the published article preview for Gössler et al., “Causal explanations of safety property violations in discrete event systems,” *Artificial Intelligence* 358 (2026), article 104588, DOI 10.1016/j.artint.2026.104588. ScienceDirect's preview describes model-based explanations of safety violations over discrete-event runs, semantic criteria including soundness and completeness, explanations tied to system branching choices, and a polynomial construction algorithm. This is close prior art for temporal, event-level causal explanation of a system run.

TracePolicy's formal target is more narrowly stated: for a fixed alerting trace-policy instance, a subset of observed event positions and explicit rules must preserve the emitted alert class across every completion in the declared Boolean retention cube. The single-version core is an AXp of the induced retention classifier. The key candidate boundary is explicit intervention on policy-rule units within a version-bound evaluator. The publisher preview does not establish whether Gössler et al.'s model or choice-explanation semantics can encode rule disabling; no absence claim or novelty conclusion follows from the preview.

The publisher confirms the work as a published journal article. The full published text could not be accessed through ScienceDirect in this environment; the linked HAL repository was also blocked by its access challenge. No preprint was substituted. The formal mapping and its limitations are recorded in `audit/DIRECT_BASELINE_MAPPING_GOSSLER_DES_2026.md`, and the study is now a row in `audit/SOTA_COMPARISON_MATRIX.csv`. The source manuscript already cites Gössler et al. and distinguishes modeled-run safety explanations from policy-decision retention cores; no manuscript changes were made before completing the full-text/theorem comparison.

## Decision and required evidence

Phase 2 remains **NO-GO**; G1 and G4 remain **NOT VERIFIED**. The direct neighbor makes it necessary to test whether the proposed policy-rule intervention adds a property that cannot be derived from the DES framework and generic AXp formalism, or supplies independently measured diagnostic value. Acquire the published full text through authorized institutional access, compare definitions and theorem hypotheses line by line, and establish an exact reduction/separation or narrow the contribution accordingly.

## Sources

- Publisher article record and preview: https://www.sciencedirect.com/science/article/pii/S0004370226001141.
- DOI: https://doi.org/10.1016/j.artint.2026.104588.
- Author institution publication listing: https://www.laas.fr/en/teams/disco/.
