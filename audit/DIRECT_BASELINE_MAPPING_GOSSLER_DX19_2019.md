# Direct prior-art mapping — Gössler et al., DX'19 discrete-event explanations

## Source identity and publication status

The full paper “Towards Causal Explanations of Property Violations in Discrete Event Systems” by Gregor Gössler, Thomas Mari, Yannick Pencolé, and Louise Travé-Massuyès is available from the authors' institutional site. The authors' institutional records classify it as a contribution to the 30th International Workshop on Principles of Diagnosis (DX'19), held in 2019, pp. 1–8, and identify HAL record `hal-02369014`. The DX'19 call for papers confirms the workshop and its formal-diagnosis scope. The accessible PDF does not itself contain a proceedings imprint or review statement, and an archival proceedings series or DOI was not located in this check. Therefore this is recorded as an author-hosted workshop contribution; its peer-review process remains **unverified**. It is an internal prior-art lead and is not added to the manuscript bibliography pending that verification. No preprint status is inferred from the hosting location alone.

The later peer-reviewed journal article by the same authors, “Causal explanations of safety property violations in discrete event systems,” *Artificial Intelligence* 358 (2026), 104588, DOI [10.1016/j.artint.2026.104588](https://doi.org/10.1016/j.artint.2026.104588), explicitly says it substantially enhances the earlier framework and discusses subsequence and choice explanations. The journal article is the publication-safe source already mapped in `DIRECT_BASELINE_MAPPING_GOSSLER_DES_2026.md`.

## Full-text comparison of the workshop paper

The 2019 paper studies explanations for violations of behavioral properties in a modeled discrete-event system under partial observation. It defines an automaton model, a safety-property observer, and logs consistent with possible executions. Its first explanation family consists of minimal subsequences of an accepting violating trace that remain sufficient for the violation. The paper identifies a weakness of this subsequence construction: a minimal event subsequence can retain occurrences that are not causally relevant in the modeled branching system. It then proposes choice-based explanations using state levels, effective choices, and safe alternatives, so the explanation can show how the system could have avoided the violation.

| Dimension | DX'19 paper | TracePolicy |
|---|---|---|
| Evaluated object | A modeled DES execution violating a behavioral safety property | A concrete alert decision produced by an explicit policy evaluator on a finite observed trace |
| Explanation content | Minimal event subsequences; then effective transition choices and safe alternatives | A sufficient, inclusion-minimal set of retained event positions and policy rules for preserving a target alert class across the declared mask completions |
| System semantics | Automaton behavior, property observer, and log-consistent executions; partial observation is explicit | Fixed evaluator semantics with Boolean event/rule retention interventions; admissible masks are defined by the implementation |
| Event treatment | Events are removed by subsequence projection; the model constrains feasible executions | Event positions are intervention units; completions need not represent behavior of an independently supplied physical-system model |
| Rule treatment | No separate policy-rule intervention coordinate appears in the inspected definitions | Rule units can be retained or neutralized jointly with event positions |
| Alternatives | Choice explanations explicitly expose branches that would avoid the property violation | The output certifies target-class preservation and deletion witnesses; it does not by itself enumerate safe system branches |
| Guarantees | Formal properties of explanation semantics are developed for DES executions | Sufficient/minimal explanations of an induced finite classifier; this maps exactly to generic AXp semantics |
| Version changes | The inspected paper fixes the modeled automaton | TracePolicy includes a paired old/new policy-decision pilot, whose explanation families also match a generic hitting-set baseline |

## Collision assessment

The DX'19 work is direct prior art for temporal event-trace explanation, and it predates the manuscript's event-position component. It prevents presenting event subsequence extraction, minimal event subsets, or formal explanations of temporal safety violations as a novel idea by themselves. The 2026 peer-reviewed extension further strengthens that conclusion by adding richer semantic explanation properties and efficient choice explanations.

The remaining distinction suggested by the texts is the explicit, joint intervention vocabulary over observed event positions and policy-rule units under a fixed operational policy evaluator. That distinction is representational at present. The DX'19 paper uses a system model to constrain executions and exposes branching choices; TracePolicy varies a policy's decision inputs and rules in its full retention cube. Neither this contrast nor the presence of explicit rule units proves a useful new capability: generic AXp theory covers the resulting sufficient-minimal cores, and Margrave/other change-impact work is close prior art for policy evolution. A theorem or independent diagnostic study must show what the event/rule split reveals or verifies beyond those foundations.

## Consequence for manuscript and gates

- Do not add the DX'19 item to the submission bibliography until its publication and review status are verified from an authoritative proceedings record.
- The peer-reviewed 2026 journal paper remains the citable source for the shared DES-explanation lineage and explicitly situates its own earlier work.
- Update novelty wording to avoid claims that TracePolicy introduces minimal event-trace explanations or temporal violation explanations generally.
- Keep G1 and G5 **NOT VERIFIED**. This deeper full-text comparison narrows the candidate novelty boundary; it does not establish it.

## Sources checked

- [Authors' institutional full-text PDF](https://homepages.laas.fr/ypencole/papers/gossler_2019_refid425.pdf)
- [Authors' institutional publication record](https://cv.hal.science/yannick-pencole)
- [DX'19 call for papers](https://easychair.org/cfp/DX-2019)
- [Peer-reviewed 2026 journal version](https://doi.org/10.1016/j.artint.2026.104588)

## Publication-status check — authoritative institutional classification

An additional check of Inria's 2019 SPADES activity report places the DX'19 paper under “Conferences without Proceedings” while listing its title and HAL record. This establishes that the item has no proceedings volume in that official publication list; it does not by itself establish whether DX'19 used peer review for workshop presentation. The publication-safe treatment remains to keep the 2019 manuscript out of the submitted bibliography and use the peer-reviewed 2026 journal article, which discusses the earlier subsequence/choice line. The 2019 full text remains useful for internal novelty analysis because the published article itself identifies that lineage.

Source: [Inria SPADES 2019 activity report](https://radar.inria.fr/report/2019/spades/bibliography.html).

