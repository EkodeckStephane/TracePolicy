# SOTA review — current-source audit (in progress)

**Audit date:** 2026-11-28
**Scope of this increment:** full-text review of sixteen directly relevant primary works, with two additional published 2026 adjacent studies screened for scope.
**Status:** preliminary; this is not a completed systematic review and does not establish novelty.

## Method and limits

The full papers linked below were opened and examined beyond their abstracts, including the sections describing the problem, formal objects or system pipeline, evaluation, and stated limitations. The comparison is intentionally epistemic: **not established in the examined source** is recorded as *unestablished*, not as proof that a capability is absent. The selected works cover policy explanation and abduction, formal feature attribution, static policy diagnosis, dynamic access-control policies, IDS alert explanation, provenance-based attack reconstruction, and distributed monitoring. Further coverage remains necessary for additional formal XAI and policy explanation variants and work specifically explaining decisions across policy versions.

## Primary full-text studies

### Marfia (2014), policy explanations by abduction and induction

Marfia presents two approaches over OWL-DL/SWRL and the PoSecCo policy language: an exact abductive/OWL-justification procedure that identifies policies involved in a permission or denial, and an inductive association-rule procedure that identifies attributes associated with privileges. The paper explicitly targets explanations of access decisions, including denials. This is a direct prior-work collision with any broad claim that TracePolicy is the first method to explain policy decisions or to use abduction for policy explanation.

The paper’s explanation object is an ontology justification or an attribute/fact pattern. The reviewed sections do not establish TracePolicy’s trace-event intervention domain, universally sufficient event–rule cores under a fixed decision semantics, inclusion-minimality over that joint intervention universe, or version-differential explanation. These distinctions are candidates for positioning, not yet a novelty proof. The paper itself warns that exact justifications may become too numerous or difficult for end users to read.

Primary source: [full proceedings paper, DOI 10.5220/0005116004570462](https://doi.org/10.5220/0005116004570462), 11th International Conference on Security and Cryptography (SECRYPT 2014), pp. 457–462.

### Gupta, Stoller, and Xu (2014), abductive administrative-policy analysis

The TDSC paper defines ACAR, an administrative framework controlling addition and removal of both facts and rules, and computes minimal sets of initial facts that make an atom reachable through sequences of authorized administrative changes. Its full text distinguishes prior frameworks that changed facts only and explains the translation of rule changes into fact changes under ACAR’s design. It is therefore a close collision for generic novelty claims about joint fact/rule reasoning, abduction, or minimality.

The target question is administrative reachability under possible future policy changes and partially unknown initial facts. It is not, as specified in the examined text, an explanation of one observed IDS decision over a fixed event trace and a policy snapshot. The unit of abduction, temporal semantics, decision-preservation condition, and operational output differ. This difference may support a narrower contribution, but only a full formal comparison against TracePolicy’s actual definitions and other neighboring work can establish that.

Primary source: [full TDSC paper, DOI 10.1109/TDSC.2013.42](https://doi.org/10.1109/TDSC.2013.42), 11(5), 412–424. An earlier version appeared in ICISS 2011; the journal version is the appropriate primary comparison for the mature algorithm and claims.

### Jiang et al. (2025), ORTHRUS

ORTHRUS uses temporal graph learning to detect malicious hosts in provenance graphs, then performs dependency analysis to reconstruct attack paths and improve quality of attribution. The full paper frames quality of attribution around analyst investigation effort and compares its output with five IDSs. Its explanation-like output is a concise attack-summary/provenance graph, not merely a feature attribution score.

This is a direct collision with broad claims that prior IDS explanations are only feature rankings or that attack attribution from provenance is unaddressed. The examined paper does not establish a universally sufficient, inclusion-minimal set of event and policy-rule interventions that preserves a particular rule-based decision. Conversely, TracePolicy’s smaller certified core does not establish equivalent forensic attribution quality, attack-path completeness, or lower analyst effort. These are distinct objectives and should be compared as such.

Primary source: [full USENIX Security 2025 paper](https://www.usenix.org/system/files/usenixsecurity25-jiang-baoxiang.pdf), pp. 7173–7192; [official conference record and artifact links](https://www.usenix.org/conference/usenixsecurity25/presentation/jiang-baoxiang).

### Wang et al. (2025), CAPTAIN

CAPTAIN is a rule-based provenance IDS with a learning module that adjusts entity-tag initialization, propagation, and alarm thresholds from false alarms. The paper describes system events and rule-triggered alarms, and evaluates detection behavior, latency, overhead, and interpretability. This directly undercuts any broad contrast between explainable rule-based intrusion detection and learning-based methods, and any characterization of rule-based PIDS as necessarily static or manually configured.

Its learned object is a detector configuration; the paper does not, in the examined sections, define a certified minimal intervention explanation over an observed trace and frozen policy version. TracePolicy’s decision-explanation guarantees, if verified, concern a different output and evaluation target. The distinction must be stated without implying CAPTAIN lacks explanations or that fixed-rule analysis is inherently superior.

Primary source: [full NDSS 2025 paper](https://www.ndss-symposium.org/wp-content/uploads/2025-822-paper.pdf); [official NDSS record](https://www.ndss-symposium.org/ndss-paper/incorporating-gradients-to-rules-towards-lightweight-adaptive-provenance-based-intrusion-detection/).

### Yu et al. (2024), formal feature attribution

The SAT 2024 paper defines formal feature attribution (FFA) as the fraction of abductive explanations containing a feature, relates abductive explanations to MUSes and contrastive explanations to MCSes, proves a #P-hardness result for exact counting, and proposes an anytime approximation using enumeration and switching. TracePolicy already includes an FFA-style analysis, but its implementation consumes the complete family of small-domain cores from its own exact enumeration; this is a definition-level adaptation, not the authors' anytime method. Cost attribution must include full core enumeration, and FFA ranks membership frequency rather than certifying a uniquely privileged cause.

Primary source: [full SAT 2024 paper, DOI 10.4230/LIPIcs.SAT.2024.30](https://doi.org/10.4230/LIPIcs.SAT.2024.30), pp. 30:1–30:23; [official Dagstuhl record and artifact metadata](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.SAT.2024.30).

### Burkart, Franz, and Huber (2021), IDS explanation framework

This full-text conference chapter proposes explanations for IDS alerts using counterfactual instances and locally faithful decision boundaries to support operator review. It establishes that alert-level explanation and operator-facing reports predate TracePolicy. Its stated problem is model-oriented local explanation; the examined text does not define an intervention over versioned policy-rule units jointly with observed event positions, nor a universal sufficiency/minimality certificate for such a domain. This is a scope distinction, not a comparative quality result.

Primary source: [full open-access chapter, DOI 10.1007/978-3-662-62746-4_9](https://doi.org/10.1007/978-3-662-62746-4_9), pp. 83–91.

### Ribeiro, Singh, and Guestrin (2018), Anchors

Anchors are local if-then rules intended to have high precision under a perturbation distribution: when an anchor holds, the black-box prediction is expected to remain the same with high probability. The paper gives a sampling-based algorithm with probability guarantees and evaluates the approach across domains, including a user study. Anchors therefore already supply local sufficient-condition explanations and empirical human-utility evidence. Their guarantee is distributional and local; it is not the universal deterministic preservation property over TracePolicy's declared finite event/rule intervention cube. The paper also discusses coverage, overly specific anchors, and perturbation-distribution realism. A comparison must separate native Anchors outputs from any exact post-certification/minimization, and must not transfer the source paper's user-study result to TracePolicy.

Primary source: [full AAAI-18 paper, DOI 10.1609/aaai.v32i1.11491](https://doi.org/10.1609/aaai.v32i1.11491), pp. 1527–1535; [official AAAI PDF](https://cdn.aaai.org/ojs/11491/11491-13-15019-1-2-20201228.pdf).

### Janicke, Cau, Siewe, and Zedan (2012), dynamic access-control policies

This work gives a compositional formal framework for specifying and verifying temporal access-control policies, including history-based constraints and policies that evolve dynamically. It establishes that temporal policy semantics and policy evolution are prior formal-policy topics. It does not, in the examined paper, provide an explanation object that identifies a minimal jointly sufficient subset of an observed IDS trace and a frozen policy version. This is a boundary in the target object, not evidence that versioning itself is novel. A detailed comparison of its policy-evolution semantics with TracePolicy's versioned decision binding remains necessary before the versioning claim can be evaluated.

Primary source: [full Computer Journal paper, DOI 10.1093/comjnl/bxs102](https://doi.org/10.1093/comjnl/bxs102); author-hosted full text at [De Montfort University](https://www.tech.dmu.ac.uk/~fsiewe/papers/helge_siewe_2012.pdf).

### Yuan et al. (2006), FIREMAN

FIREMAN models firewall configurations as finite-state programs and applies BDD-based static analysis to detect policy violations and rule inconsistencies/inefficiencies across individual and distributed firewalls and network paths. The paper reports confirmed production misconfigurations. It is prior art for formal rule analysis and distributed policy debugging, while its object is static packet-space/path compliance rather than an explanation of a particular observed IDS trace decision through joint event/rule retention.

Primary source: [full IEEE S&P 2006 paper, DOI 10.1109/SP.2006.16](https://doi.org/10.1109/SP.2006.16); author-hosted full text at [UC Davis](https://www.cs.princeton.edu/courses/archive/fall10/cos561/papers/FireMan06.pdf).

### Hu, Ahn, and Kulkarni (2012), FAME firewall anomaly management

FAME partitions packet space into disjoint regions associated with sets of firewall rules, thereby identifying multi-rule overlap, conflict and redundancy; it also supplies visual diagnosis and resolution strategies. The source directly collides with any broad claim that identifying interacting or redundant policy rules is new. Its diagnosis concerns static packet-space anomalies and rule resolution, not event evidence and preservation of one version-bound intrusion decision.

Primary source: [full IEEE TDSC paper, DOI 10.1109/TDSC.2012.20](https://doi.org/10.1109/TDSC.2012.20), 9(3), 318–331; [author-hosted full text](https://sefcom.asu.edu/publications/detecting-resolving-firewall-tdsc2012.pdf).

### Cheng et al. (2024), KAIROS

KAIROS is a whole-system provenance PIDS whose temporal graph model scores anomalous system events and reconstructs compact attack-summary graphs. The authors explicitly treat attack reconstruction and human investigation as central design/evaluation dimensions and discuss dataset and metric limitations in PIDS evaluation. This is a direct collision with broad IDS explainability or attack-investigation claims. KAIROS explains/investigates activity through graph summaries; TracePolicy's possible distinction is a decision-preservation certificate over explicit event and policy-rule interventions. The outputs, assumptions and utility measures differ, so no comparative superiority follows.

Primary source: [full IEEE S&P 2024 paper, DOI 10.1109/SP54263.2024.00005](https://doi.org/10.1109/SP54263.2024.00005), pp. 3533–3551; [authors' full text](https://tfjmp.org/publications/2024-sp.pdf).

### Wu et al. (2023), Paradise

Paradise presents a real-time, generalized, distributed provenance-based IDS. It represents process behavior in feature vectors and distributes independent detection work, addressing heterogeneous provenance collection and distributed monitoring. This establishes distributed PIDS as substantial prior art. It does not define a jointly sufficient minimal event/rule explanation for a versioned declarative policy decision. TracePolicy's cross-instance integration must therefore be described as a bounded systems demonstration, not as a new distributed IDS architecture or evidence of distributed attack-detection performance.

Primary source: [full IEEE TDSC paper, DOI 10.1109/TDSC.2022.3160879](https://doi.org/10.1109/TDSC.2022.3160879), 20(2), 1624–1640; [author-hosted full text](https://darrelllong.github.io/pdfs/wu-paradise.pdf).

### Brucker and Petritsch (2011), versioned policy analysis and replay

This framework stores policy versions and access-control logs together, including the active policy version, decision, obligations, and context attributes. It supports replaying a recorded request against another policy version and comparing the resulting decisions; the paper illustrates precisely this kind of cross-version re-evaluation. Policy version comparison and replay are therefore established prior art. The reviewed work does not define a subset-minimal joint intervention over the recorded trace and policy rules, nor a differential explanation certificate for why a decision changed. Those distinctions are candidate differences requiring direct formal and experimental comparison, rather than grounds for a broad novelty claim about version-aware explanation.

Primary source: [full IEEE POLICY 2011 paper, DOI 10.1109/POLICY.2011.47](https://doi.org/10.1109/POLICY.2011.47), pp. 105–112; [author-hosted publication record](https://brucker.ch/publications/by-topic/) and [full text](https://logicalhacking.com/publications/brucker.ea-framework-2011/brucker.ea-framework-2011.pdf). The author-copy PDF's title block reverses the author order; the proceedings contents and Brucker's publication record identify Achim D. Brucker first and Helmut Petritsch second, which is used here.

### Fisler et al. (2005), Margrave semantic policy differencing

Margrave analyzes XACML access-control policies using multi-terminal binary decision diagrams. Its change-impact component compares two policy versions and identifies request contexts whose outcomes differ, including changes such as deny-to-permit; users can query the semantic difference and verify properties of the change. This is direct prior art for semantic version differencing and for enumerating the request contexts that explain where policy behavior changes. The output is a set/region of attribute requests with changed outcomes. The reviewed paper does not define a subset-minimal joint intervention over an observed temporal event trace and policy-rule units, with a sufficient target-decision certificate and deletion witnesses. TracePolicy's current core instead keeps one policy version fixed while varying the retained event and rule units of a concrete observed decision. The distinction is narrower than “explanations under versioned policies,” and its practical value requires direct comparison.

Primary source: [full ICSE 2005 paper, DOI 10.1145/1062455.1062502](https://doi.org/10.1145/1062455.1062502), pp. 196–205; [Brown University publication page and full-text link](https://static.cs.brown.edu/~sk/Publications/Papers/Published/fkmt-verif-change-impact-xacml/); [author-hosted PDF](https://www.cs.cmu.edu/~mtschant/pubs/fkmt-verif-change-impact-xacml.pdf).

**Direct output overlap with the paired pilot:** Margrave's change-analysis decision diagram uses terminals for ordered pairs of policy outcomes and represents the request regions mapped to each pair (Section 6). The TracePolicy pilot also targets an exact old/new output pair. The pair-valued explanandum and change-region view therefore have direct prior-art overlap. The candidate distinction is the local subset-minimal retention certificate over temporal event positions and explicit edit interventions; its added value over Margrave's queryable regions and a generic constrained AXp is unproved. See `audit/DIRECT_BASELINE_MAPPING_MARGRAVE_AXP_2026-11-28.md` for the formal correspondence and a fair comparison protocol.

### Artelt et al. (2023), contrasting explanations for model adaptations

Artelt et al. explicitly study explanation across an old and an adapted decision model. Their framework compares local contrasting explanations under both models to identify cases where underlying reasoning changed, including cases where predictions agree; it also proposes selecting affected input regions and constraining adaptation to preserve explanations. The paper's concrete method compares counterfactuals and pertinent positives over model-input features, with experiments on adapted classifiers and regression models. This is close prior art for explanation differences under system updates and directly narrows any claim that explaining a decision-system change is itself new.

TracePolicy's pilot instead defines an exact ordered pair of policy alert classes and a universal-sufficiency/minimality problem over a common event-retention intervention plus explicit atomic policy edits. The reviewed Artelt et al. text does not establish that exact output contract or temporal event/policy-edit intervention. This difference is a candidate boundary only: TracePolicy's pair-valued target can be encoded as a generic AXp, and its pilot has no direct baseline, so distinct scientific value remains unproved.

Primary full text: [Springer Nature open-access article, DOI 10.1007/s11063-022-10826-5](https://doi.org/10.1007/s11063-022-10826-5), *Neural Processing Letters* 55, 5273–5297 (2023); [full-text HTML](https://link.springer.com/article/10.1007/s11063-022-10826-5).

### Gössler et al. (2026), causal safety-violation explanations for discrete-event systems

This is a close published formal-XAI/DES neighbor. The accessible publisher article preview presents a model-based framework for explaining why a safety property was violated on a system run. It defines explanations through their semantics over possible system traces, discusses observation consistency, soundness, completeness, causality, and contrastiveness, and introduces “choice explanations” based on system branching. It also reports an algorithm with quadratic state precomputation and linear run-construction cost, supported by embedded-system examples and benchmarks. The authors distinguish this symbolic model-based approach from data-driven post-hoc XAI.

The TracePolicy manuscript targets a different local object: a concrete alert class from a version-bound policy evaluator, preserved under all completions that retain a selected set of observed event positions and explicit policy rules. Its single-version core is a generic AXp of the induced retention classifier. The most plausible boundary is therefore the explicit joint intervention on event positions and policy-rule units, not temporal explanation, causality, event-based explanation, or minimal sufficient explanation in general. Whether Gössler et al.'s model/choice semantics can represent or subsume disabled-policy-rule interventions is **not established**. Expanded indexed text from the published publisher page supplies the article's contribution statement and section summaries, but not its definitions, theorem hypotheses, proofs, or implementation details. The exact theorem-level comparison remains open; no capability is presumed absent based on an incomplete preview.

The authors' linked `ddexplain` implementation (public `main`, commit `7153c85c0a2e568c7ec2a36d93776465f6a04fe4`) was inspected as supplementary implementation evidence. Its choice-explanation code organizes model transitions by controllable/uncontrollable choice levels and constructs a transition-system semantics for explained traces. No explicit policy-rule deletion coordinate appears in the inspected API. This narrows the implementation-level comparison only; it does not establish that explicit policy rules cannot be encoded in the DES model or that the theory cannot subsume TracePolicy. The source-level evidence and hashes are recorded in `audit/DIRECT_BASELINE_MAPPING_GOSSLER_DES_2026.md`.

Primary published source: [*Artificial Intelligence* 358 (2026), article 104588, DOI 10.1016/j.artint.2026.104588](https://doi.org/10.1016/j.artint.2026.104588); [ScienceDirect article preview](https://www.sciencedirect.com/science/article/pii/S0004370226001141). Direct mapping: `audit/DIRECT_BASELINE_MAPPING_GOSSLER_DES_2026.md`.

### Ignatiev et al. (2020), abductive and contrastive explanation duality

This full-text paper establishes a formal relationship between local abductive explanations (“why this prediction?”) and contrastive explanations (“what change would alter it?”): each family is the set of minimal hitting sets of the other, using the MUS/MCS duality. Consequently, minimal sufficient explanations and minimal change explanations, and their enumeration, are mature formal-XAI topics. TracePolicy must locate its contribution in the particular semantics of retained trace events and policy rules, its version binding, and any independently verified certificates; inclusion-minimality and MUS/MCS-style reasoning alone are not novel contributions.

Primary source: [published Springer chapter, AIxIA 2020 proceedings (published 2021), DOI 10.1007/978-3-030-77091-4_21](https://doi.org/10.1007/978-3-030-77091-4_21), pp. 335–355. The cited object is the published proceedings chapter; a preprint copy is not used as the bibliographic authority.

## Additional published 2026 adjacent studies screened

### Epalle and Dara (2026), confusion-aware alert triage

This published Applied Sciences article combines per-attack-type reliability estimates, SHAP-based explanation checks, and a three-way alert-routing policy on UNSW-NB15 and CIC-IDS2017. It is relevant to the manuscript's treatment of IDS explanation quality and operational utility, but its explanandum is an ML detector's predicted attack class and its routing decision. It does not address explicit event/rule retention under a fixed policy semantics, so it is adjacent evaluation literature rather than a direct formal collision. The authors identify analyst evaluation as future work, which also illustrates that a proposed analyst-facing interface and demonstrated analyst utility are different claims.

Primary published source: [Applied Sciences 16(21), 10746 (2026), DOI 10.3390/app162110746](https://doi.org/10.3390/app162110746); [publisher full text](https://www.mdpi.com/2076-3417/16/21/10746).

### Heo and Baik (2026), XAI-IDF

This published proof-of-concept integrates tabular IDS, SHAP, evidence packaging, event correlation, timeline reconstruction, and controlled MITRE ATT&CK mapping. Its evaluation uses anonymous generated features and simulated incidents, and the article expressly limits its ATT&CK results to rule coherence rather than operational or expert-validated mapping. It is relevant as recent applied integration work, but does not define TracePolicy's formal decision-preserving event/rule intervention problem. Its evidence packaging and event correlation are therefore adjacent system functions, not evidence of a direct novelty collision or comparative superiority.

Primary published source: [International Journal of Advanced Smart Convergence 15(3), 131–147 (2026), DOI 10.7236/IJASC.2026.15.3.131](https://doi.org/10.7236/IJASC.2026.15.3.131); [publisher full text and article record](https://koreascience.kr/article/JAKO202627543329699.page).

## Collision findings

1. **Generic policy explanations are established prior art.** Marfia (2014) already provides abductive explanations for permission and denial decisions.
2. **Joint handling of facts and rules is established prior art for a different problem.** Gupta et al. (2014) compute abductive reachability conditions under administrative changes to facts and rules. A “facts plus rules” combination alone cannot be the novelty claim.
3. **IDS attribution and causal-path output are established prior art.** ORTHRUS provides path reconstruction and analyst-oriented attribution; the manuscript must define its decision-level certification separately and avoid claiming forensic superiority without evidence.
4. **Rule-based PIDS can be adaptive and learning-enabled.** CAPTAIN makes a static-versus-adaptive dichotomy untenable.
5. **Potentially differentiating conjunction:** explanations over a concrete observed event trace and a frozen/versioned decision policy, where both event units and policy-rule units are admissible interventions, with a checkable universal-sufficiency certificate and per-unit necessity witnesses. This is only a *candidate distinction*: its exact semantics, novelty against all neighboring work, nontrivial empirical value, and practical relevance remain unverified.
6. **Formal feature attribution is not an equivalent baseline by default.** It averages membership across all abductive cores; TracePolicy's FFA-style computation inherits the cost of complete core enumeration and should be compared on that precise basis.
7. **IDS counterfactual frameworks already target alert explanations.** The paper must distinguish its retained-evidence decision certificate from model-local boundary/counterfactual explanations, without claiming these are invalid or less useful.
8. **Policy debugging is established prior art.** FIREMAN and FAME analyze misconfiguration, conflicts, shadowing/redundancy and rule interactions, including distributed firewall configurations. TracePolicy's bounded diagnosis cannot be claimed as the first formal policy diagnosis; its target is a trace-conditioned alert and declared versioned intervention domain.
9. **Attack reconstruction and distributed PIDS are established capabilities.** KAIROS generates attack-summary graphs for investigation, and Paradise provides real-time distributed provenance-based detection. TracePolicy must delimit its explanation contract and one cross-instance systems demonstration from these broader detection/reconstruction capabilities.
10. **Policy-version replay and decision comparison predate TracePolicy.** Brucker and Petritsch bind log records to active policy versions and replay requests against alternative versions. The candidate distinction is a trace-and-rule intervention core or a certified explanation of the decision difference; its semantics and value still need direct comparison.
11. **Formal abductive/contrastive duality is established.** Ignatiev et al. connect AXps and CXps through MUS/MCS and minimal hitting-set duality. TracePolicy's novelty cannot rest on minimal sufficient sets, subset-minimality, or this duality alone.
12. **Semantic policy change-impact analysis is established.** Margrave computes request contexts whose access decisions differ between policy versions and permits queries over those differences. TracePolicy cannot claim that version comparison or identifying changed-decision contexts is new. Its current candidate distinction is a local explanation over the events and rules of one observed intrusion decision; it is not yet a differential explanation of why a policy update changed the decision.
13. **Explanation comparison across system updates predates TracePolicy's pilot.** Artelt et al. compare contrasting explanations under old and adapted models, identify changed reasoning, select affected regions, and constrain updates to preserve explanations. The paired event/edit certificate is a different output contract, but its pair-valued target reduces to generic AXp and no comparative utility is shown; novelty is unresolved.
14. **Causal and event-level explanation of temporal safety violations is established prior art.** Gössler et al. (2026) provide semantic explanations of violations over DES runs, with soundness/completeness criteria, contrastive framing, and a branching-choice explanation algorithm. TracePolicy must delimit its target as preservation of a policy alert class over an explicit event/rule retention cube. Its candidate rule-intervention distinction and added value remain unverified; the indexed publisher page was informative, but full definitions and proofs were unavailable for a theorem-level comparison.

## Required next comparisons

- Inspect the actual manuscript definitions and theorems line by line against these papers; determine whether TracePolicy’s rule units are policy rules, operational detector rules, or both.
- Audit the complete proof of every claimed certificate and distinguish preservation of the observed decision from causal attribution of the attack.
- Examine additional SHAP/LIME and formal-XAI/MUS-MCS full texts; compare native output, intervention domain, sufficiency, minimality notion, and certification cost. Anchors and one counterfactual IDS framework have been reviewed.
- Compare TracePolicy's paired-version example and formal change explanation directly with Brucker and Petritsch (2011), including recorded context, policy version, replay, and decision-difference outputs.
- Compare the policy-version object and output directly with Margrave's semantic change-impact analysis, including its changed request regions, query operations, and attribute representation.
- Compare the paired event/edit AXp pilot with Artelt et al. (2023), including exact explanandum, feature/edit interventions, minimality, selection of changed cases, and the explanation-persistence objective.
- Review further policy debugging, provenance-based explanation, temporal/versioned policies, and distributed monitoring sources, including sources already collected in `revision_audit/literature_evidence.md`; the additional full texts narrow but do not exhaust these topics.
- Search for work post-dating the manuscript’s current literature cutoff and confirm publication/version metadata from publisher or proceedings records.
- Apply the manuscript bibliography inclusion rule recorded in `audit/PREPRINT_CITATION_POLICY.md`: cite a peer-reviewed publication version when one exists; keep unpublished preprints out of the manuscript bibliography and use them only as internal discovery leads. Verify all source versions before final bibliography freeze.
- Complete the direct Gössler et al. (2026) comparison in `audit/DIRECT_BASELINE_MAPPING_GOSSLER_DES_2026.md` after obtaining the published version of record or an author manuscript whose post-peer-review status is verified; compare exact choice-explanation semantics and theorem hypotheses with the explicit policy-rule intervention domain.
- Establish whether the contribution is substantial enough for the current Computers & Security submission policy; journal-fit remains an independent blocking issue in `SCIENTIFIC_GAP_REGISTER.csv`.

## Phase decision

**NO-GO for closing Phase 2.** Sixteen full texts are reviewed, two published adjacent studies are screened, and the publisher preview of one direct DES prior work is mapped. The required full-text collision matrix and theorem-level comparison remain incomplete. No claim of originality or journal suitability is made by this increment.

## Full-text prior-art update — Gössler et al. DX'19

The authors' full-text workshop contribution is now directly reviewed. It defines minimal subsequence explanations for a safety-property violation in an automaton-based DES model with a partial-observation log, identifies that such subsequences can preserve events not causally relevant under model branching, and proposes choice-based explanations exposing effective choices and safe alternatives. This is direct prior art for formal event-trace explanation and minimal event subsequences, predating TracePolicy's event-position component. Broad novelty claims about temporal event explanations are therefore unsupported.

The author-hosted PDF and institutional publication records identify a DX'19 workshop contribution (HAL `hal-02369014`); this audit did not verify a proceedings imprint, archival volume, or review statement. Under the project's citation rule, the 2019 item remains an internal prior-art lead and is omitted from the manuscript bibliography pending verification of its publication/review status. The peer-reviewed 2026 journal article is the publication-safe source for this lineage and states that it substantially extends the earlier framework. The candidate difference remains the explicit joint event-position/policy-rule retention intervention; its policy-specific value is unproved.

Detailed source-to-claim comparison: `audit/DIRECT_BASELINE_MAPPING_GOSSLER_DX19_2019.md`.

Publication-status check: Inria's 2019 SPADES activity report places the DX'19 item in its “Conferences without Proceedings” section. This confirms the absence of an archival proceedings volume in that official list but does not establish the workshop's presentation-review process. The workshop manuscript remains internal prior-art evidence and excluded from the submitted bibliography. The journal version of record remains the submitted source for this lineage.

### Lamperti and Zanella (2024), minimalist DES diagnosis

This published OASIcs DX 2024 proceedings paper studies model-based diagnosis during monitoring of asynchronous distributed DESs. It incrementally returns subset-minimal fault sets that entail an exact ordered observation sequence, using a lazy diagnoser and partial online knowledge compilation. It explicitly distinguishes the fault-diagnosis output from all diagnoses and states limits involving uncertainty and non-diagnosable faults. This is relevant adjacent work for claims about minimal reasoning over temporal event systems and efficient exact output generation. It does not explain an intrusion-alert class, intervene on observed event-position and policy-rule features, or compute a policy-preserving sufficient explanation. It should not be treated as a direct same-task baseline absent a semantics-preserving encoding.

Source-to-claim mapping: `audit/DIRECT_BASELINE_MAPPING_LAMPERTI_ZANELLA_DX2024.md`.

