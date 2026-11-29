# Direct baseline mapping — Gössler et al. (2026), discrete-event explanations

**Date:** 2026-11-29
**Status:** expanded publisher-page text checked; full-text definition/theorem verification remains open.

## Sources and access status

The work is a published journal article: Gössler, Mari, Pencolé, and Travé-Massuyès, “Causal explanations of safety property violations in discrete event systems,” *Artificial Intelligence* 358 (2026), article 104588, DOI [10.1016/j.artint.2026.104588](https://doi.org/10.1016/j.artint.2026.104588). The publisher record and indexed article text were examined. ScienceDirect exposes the abstract, introduction, contribution statements, section descriptions, and some section snippets, while requiring institutional access or purchase for the full text. The authors' institutional publication record classifies it as a journal article and identifies HAL record `hal-05790283v1`. The HAL API lists a version-1 file matching the article title and DOI, but the file could not be retrieved here and its manuscript-version status could not be established. No HAL/preprint copy is used as evidence. Publication identity is verified; line-by-line definitions, theorem statements, proofs, and algorithm details remain unchecked against the version of record.

Publisher source: [ScienceDirect article preview](https://www.sciencedirect.com/science/article/pii/S0004370226001141). Institutional publication record: [LAAS-CNRS DISCO publications](https://www.laas.fr/en/teams/disco/).

## Comparison from accessible published text

| Dimension | Gössler et al. (2026), as established by publisher preview | TracePolicy manuscript |
|---|---|---|
| Problem | Explain why a safety property was violated during a modeled system run. | Explain the alert class emitted by a version-bound explicit event-policy evaluator. |
| Model | Explicit DES behavioral model; the article preview describes implicit automata, variables, executions, safety-property observers, and partial observation. | Policy evaluator and a concrete observed trace prefix with reconstructed state; no complete model of all physically admissible system behavior is required for the AXp retention check. |
| Explanation semantics | Explanations receive semantics as sets of system traces/behaviors; desired properties include consistency with observation, soundness, completeness, causality, and contrastiveness. The article develops “choice explanations” tied to system branching choices and reports a polynomial-time construction. | For a fixed instance, form `h_x(ρ) = Class(x↓ρ)` over the full Boolean retention cube. A core is a subset-minimal set of factual event/rule literals sufficient to preserve the observed alert class for every completion. Per-unit release witnesses establish ordinary AXp minimality. |
| Event treatment | Prior work on subsequence explanations and the newer choice-explanation framework reason about execution events and system behavior. | Event-position units are neutralized by a state-preserving stutter that keeps their position/time; events outside the selected horizon remain fixed background. |
| Rule/model treatment | The accessible preview discusses modeled behavior, variables, and branching choices. It does not establish whether or how explicit policy clauses are independently intervenable as units. | Rules in the bound policy version are explicit intervention units and may be disabled, jointly with event positions. |
| Guarantee target | Characterize the behaviors consistent with observation that violate a safety property; the preview describes soundness, completeness, and precision. | Preserve one concrete alert class over every declared retention-mask completion. This is not a claim that all model-consistent violating behaviors have been characterized. |
| Complexity/evidence | The preview reports quadratic-in-state precomputation followed by run construction linear in state count and execution length, plus case studies and benchmarks. | Exhaustive minimization is bounded to 18 event/rule units with exponential worst-case cost in the implementation; local evaluation evidence is reported on controlled and external datasets. |

## Scientific implications

1. **Temporal traces and causal explanations of run-level safety violations are established prior art.** The manuscript should not position TracePolicy as introducing formal explanation of temporal executions, causal explanation of a violating run, or compact event-based explanation in general. Its current Related Work already cites this paper and labels it a close systems-level explanation setting.
2. **The single-version TracePolicy core is also a generic local AXp.** Its sufficiency, inclusion-minimality, and deletion-witness structure therefore do not distinguish it from the general formal-XAI literature. The potential difference narrows to the concrete policy-conditioned decision function and the explicit joint intervention over trace positions and policy-rule units.
3. **That candidate difference is not yet demonstrated to be scientifically substantial.** A different unit vocabulary alone does not establish a new explanation property. The article preview does not reveal whether its branching-choice semantics can encode rule removal or whether TracePolicy's policy-rule interventions imply a result unavailable to the DES framework. The full-text definitions, theorems, and algorithms must be compared before claiming this boundary.
4. **The explananda and guarantees are not currently equivalent.** Gössler et al. target a safety-property violation and the semantics of model-consistent behaviors. TracePolicy targets preservation of an alert class over all Boolean masks in its declared intervention cube, some of which may not correspond to behaviors permitted by an independent physical system model. TracePolicy's “causal” terminology must remain explicitly decision-relative and must not imply the DES paper's model-based causal explanation guarantees.
5. **No superiority conclusion follows.** The task, formal model, intervention universe, and evaluation evidence differ; TracePolicy has no head-to-head baseline against the DES method.

## Expanded publisher-page text checked on 29 November

The publisher's indexed version-of-record page now exposes more than the abstract. Its introduction and contribution list state that the paper formalizes semantic explanation requirements for DES, including soundness, completeness, causal relevance, and contrastiveness; revisits subsequence explanations; introduces choice explanations based on system branching; uses implicit automata with variables; proves the stated properties for its choice explanations; and gives an algorithm whose reported cost is quadratic in model-state count for precomputation, then linear in state count and run length for a query. The paper demonstrates a two-car adaptive-cruise-control system and a Therac-25 software slice. These details strengthen the prior-art mapping for formal trace explanations and modeled-system explanations.

The expanded indexed text still does not expose the definitions and proof details needed to establish whether its choice coordinates can encode deletion of explicit policy rules, whether a TracePolicy evaluator can be embedded while preserving the DES paper's semantic guarantees, or whether its framework subsumes any joint event/rule retention core. No equivalence or separation is inferred from the absence of those details in the preview. This is a sharper published-source comparison, not completion of the full-text requirement.

## Companion implementation inspected

The article links to the authors' `ddexplain` repository, whose README identifies it as the implementation of the published article's algorithms and labels the project “Final version.” The public `main` reference resolved to commit `7153c85c0a2e568c7ec2a36d93776465f6a04fe4` on 29 November 2026. At that commit, the implementation organizes explanations around choice-effective transitions, levels of controllable/uncontrollable choice, strict partial orders, and a generated transition-system semantics over behaviors consistent with the model. Its source has named `ChoiceExplanation`, `Semantics`, and `TraceExplanation` components. This supports the reading of choice explanations as model-transition explanations with trace-set semantics, not as TracePolicy-style Boolean retention cores by definition.

The inspected implementation does not expose an explicit policy-rule deletion coordinate in its choice-explanation API. This does **not** prove that rule interventions cannot be encoded in an implicit-automata model, and the implementation alone cannot establish the article's theorem boundary. The full published definitions and proofs remain necessary before asserting a separation or subsumption result. The source snapshot is recorded for internal analysis only; the manuscript continues to cite the peer-reviewed journal article.

Implementation source: [authors' ddexplain repository](https://gitlab.laas.fr/ypencole/ddexplain), public `main` at commit [`7153c85c0a2e568c7ec2a36d93776465f6a04fe4`](https://gitlab.laas.fr/ypencole/ddexplain/-/commit/7153c85c0a2e568c7ec2a36d93776465f6a04fe4). Locally inspected files and SHA-256: `ChoiceExplanation.cc` `A3C894CB3F33D6D0983B0169575A09E5864170F8FAB5EC991F06452D3D35828B`; `Semantics.cc` `2B1CEF60B372154EC807AEFAE7328A3D2D4125D03DDDBACB232934A1886DE5DA`; `ChoiceExplanation.hh` `A10A8ABD3A30FAF47E01E3120006969F7EE6605C44E3132CCBC6A67A304948D7`; `TraceExplanation.cc` `6D53891A81C3A42F028EECCF608C32AFC16B8469A06397EC0BAA8D3558264D9F`.

## Required continuation

- Obtain the published full text through an authorized institutional route or the publisher's linked accepted manuscript; do not substitute an unreviewed preprint.
- Compare definitions of explanation semantics, observation consistency, soundness/completeness/precision, causality, contrast case, event omission, and branching choice line by line against TracePolicy Definitions and Theorems.
- Determine whether a finite transition-policy evaluator and disabled-rule interventions can be encoded in their implicit automata/choice framework, and whether any resulting encoding preserves their guarantees.
- If a formal reduction or separation exists, prove it. If not, keep the novelty boundary explicitly provisional.
- Reassess manuscript statements that use “causal,” especially “auditable causal statement,” to ensure they mean only the declared retention dependence and not system-level causal attribution.

## Phase decision

**NO-GO.** The peer-reviewed journal article is close prior art for semantic, causal, and contrastive explanations of modeled discrete-event executions. Expanded publisher-page text sharpens that comparison, but the full-text/theorem-level mapping and a demonstrated policy-specific property or independent practical benefit remain unavailable. G1 and G4 remain NOT VERIFIED.

