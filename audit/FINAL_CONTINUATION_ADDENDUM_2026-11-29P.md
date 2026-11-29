# Continuation addendum P â€” 29 November 2026

## Phase 2: expanded check of the closest published DES source

The published GÃ¶ssler et al. article was checked again from its ScienceDirect version-of-record page, which now exposes indexed text beyond the abstract. The page confirms the article's own description of the formal target: a discrete-event system with an explicit behavioral model defining possible behaviors; a safety-property violation in a run; semantic explanation properties including soundness, completeness, causal relevance, and contrastiveness; and choice explanations based on system branching. The article also reports implicit automata with variables, proofs of its stated properties, a polynomial construction (quadratic precomputation in model-state count, then linear construction in state count and run length), and case studies on adaptive cruise control and a Therac-25 software slice.

This strengthens the related-work boundary. TracePolicy's single-version core remains a generic AXp over a retention classifier. GÃ¶ssler et al. independently establish formal explanations of temporal DES executions under model semantics, so novelty cannot be claimed for temporal, causal, trace-based, or minimal sufficient explanation in general. TracePolicy's possible distinction remains the explicit intervention over policy-rule units jointly with event positions and its version-bound alert-class explanandum. A unit-vocabulary difference is not itself a contribution.

The publisher's indexed page did not provide the full definitions, theorem hypotheses, proofs, or implementation details needed to decide whether the DES choice semantics can encode deletion of explicit policy rules, whether a TracePolicy evaluator can be embedded while preserving the DES guarantees, or whether the prior framework subsumes the proposed joint retention explanation. No equivalence or separation is inferred from missing preview text. A HAL API record identifies a file linked to the published DOI, but the file could not be retrieved and its manuscript-version status could not be verified. It was not used as evidence or cited as an article. The comparison therefore remains incomplete and G1/G4 remain NOT VERIFIED.

Primary published source: [GÃ¶ssler et al., *Causal explanations of safety property violations in discrete event systems*, Artificial Intelligence 358 (2026), 104588, DOI 10.1016/j.artint.2026.104588](https://doi.org/10.1016/j.artint.2026.104588); [ScienceDirect version-of-record page](https://www.sciencedirect.com/science/article/pii/S0004370226001141). The source-level map is `audit/DIRECT_BASELINE_MAPPING_GOSSLER_DES_2026.md`.

## Phase 0: commit and CI reference

Commit `2caed1995ffcce248407297128ac7ff10b3819f2` is the designated remote branch head at the time this addendum was drafted. GitHub Actions run `46243034881` completed successfully on that exact SHA. The current source updates are still local until their next remote commit and CI result; this addendum does not claim that its own forthcoming commit has passed CI.

## Decision

Overall decision remains **NO-GO**. No gate was upgraded by the richer publisher preview. Continue with the theorem-level prior-art mapping, independent policy-specific value, and external-validation work; preserve the preprint exclusion rule across all submitted files.

