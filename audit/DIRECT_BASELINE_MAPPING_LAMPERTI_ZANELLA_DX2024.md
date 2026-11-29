# Direct adjacent-method mapping — Lamperti and Zanella (DX 2024)

## Publication and source validation

Gianfranco Lamperti and Marina Zanella, “Minimalist Diagnosis of Discrete-Event Systems,” appears in the published 35th International Conference on Principles of Diagnosis and Resilient Systems (DX 2024) proceedings, OASIcs volume 125, article 12, pages 12:1–12:20, DOI [10.4230/OASIcs.DX.2024.12](https://doi.org/10.4230/OASIcs.DX.2024.12). The publisher page provides the full paper, volume, publication date, and citation metadata. This is an archival proceedings publication, not an unpublished preprint.

## Full-text scope and method

The paper studies model-based diagnosis during monitoring of asynchronous distributed DESs. A model is a network of communicating finite automata with normal and faulty transitions; observations are ordered, exact event labels. A diagnosis is the set of faults on a model trajectory that entails the observed sequence. The paper's engine incrementally computes subset-minimal diagnoses only, using a lazily generated minimalist diagnoser and online partial knowledge compilation. It proves soundness of the computed minimal diagnoses and argues that their intersection retains the faults certain under the stated observation assumptions; it explicitly notes incompleteness relative to all diagnoses and limits when observations are uncertain or faults are not diagnosable.

| Dimension | Lamperti–Zanella (2024) | TracePolicy |
|---|---|---|
| Input | Explicit compositional DES and ordered observations | Finite recorded event trace and explicit detector policy |
| Output | Minimal sets of modeled fault transitions consistent with observations | Sufficient, inclusion-minimal event-position/rule sets preserving the policy's factual decision over the declared intervention cube |
| Reasoning relation | Abduction over model trajectories: faults entail the observation | Universal decision preservation under retention interventions |
| Temporal treatment | Incremental monitoring over ordered observations; qualitative time | Finite positions/windows and policy-defined temporal conditions |
| Minimality | Subset-minimal fault set among diagnoses | Subset-minimal sufficient feature/intervention set; exactly generic AXp for the induced Boolean classifier |
| Algorithmic contribution | Lazy automaton-based incremental generation and partial knowledge compilation | Exhaustive exact search, bounded at 18 units in the reviewed implementation; generic AXp baseline recovers tested core families |
| Relevance | Published formal-DES diagnosis and minimality baseline; not an alert-explanation or policy-rule intervention method | Alert-class preservation and explicit policy-rule interventions |

## Collision assessment

This work establishes that subset-minimality and efficient enumeration in temporal DES diagnosis are active formal-method topics, and it provides a useful adjacent comparator for claims about exact minimal explanations or runtime efficiency. It does not compute TracePolicy's target: it diagnoses faults that entail an observation rather than selecting observed event/rule units that preserve a classifier decision. Its model-constrained trajectories, fault assumptions, and incremental observation semantics differ from TracePolicy's full retention-mask cube.

The paper therefore narrows generic claims about “first” minimal reasoning on temporal events or finite-state systems but is not a same-task baseline for policy-conditioned decision explanation. A fair empirical comparison would need to define a meaningful common task; simply treating TracePolicy rule deletions as DES faults would change the semantics and require a documented encoding. No direct runtime or accuracy superiority can be inferred.

## Manuscript implication

If the related-work section retains a broad discussion of formal DES diagnosis or uses algorithmic efficiency as a contribution, cite this published proceedings paper and distinguish model-based fault diagnosis from policy-decision explanation. Do not present it as an explainer baseline without a semantics-preserving adapter. Reviewers should be able to see that minimality itself is inherited and that TracePolicy's candidate distinction is its explicit event/rule intervention semantics, whose independent scientific value remains open.

