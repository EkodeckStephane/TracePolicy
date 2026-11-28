# Direct baseline mapping — Gössler et al. (2026), discrete-event explanations

**Date:** 2026-11-28  
**Status:** publisher-preview comparison; full-text verification remains open.

## Sources and access status

The work is a published journal article: Gössler, Mari, Pencolé, and Travé-Massuyès, “Causal explanations of safety property violations in discrete event systems,” *Artificial Intelligence* 358 (2026), article 104588, DOI [10.1016/j.artint.2026.104588](https://doi.org/10.1016/j.artint.2026.104588). The publisher record and indexed article preview were examined. The ScienceDirect record reports institutional access or purchase for the full text; the full article could not be accessed in this audit. The authors' institutional record classifies the work as a journal article and lists HAL record `hal-05790283v1`, but the HAL record/download was blocked by its access challenge in this environment. Accordingly, the publication identity is verified, while detailed theorem-level comparison is limited to the publisher's abstract, introduction, contribution summary, section snippets, and conclusion preview.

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

## Required continuation

- Obtain the published full text through an authorized institutional route or the publisher's linked accepted manuscript; do not substitute an unreviewed preprint.
- Compare definitions of explanation semantics, observation consistency, soundness/completeness/precision, causality, contrast case, event omission, and branching choice line by line against TracePolicy Definitions and Theorems.
- Determine whether a finite transition-policy evaluator and disabled-rule interventions can be encoded in their implicit automata/choice framework, and whether any resulting encoding preserves their guarantees.
- If a formal reduction or separation exists, prove it. If not, keep the novelty boundary explicitly provisional.
- Reassess manuscript statements that use “causal,” especially “auditable causal statement,” to ensure they mean only the declared retention dependence and not system-level causal attribution.

## Phase decision

**NO-GO.** The peer-reviewed journal article is a close temporal-explanation prior art. Publisher-preview evidence sharpens the comparison, but the full-text/theorem-level mapping and a demonstrated policy-specific property or independent practical benefit remain unavailable. G1 and G4 remain NOT VERIFIED.
