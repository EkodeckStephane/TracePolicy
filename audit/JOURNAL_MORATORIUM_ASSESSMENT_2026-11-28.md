# Computers & Security AI/ML moratorium fit assessment

**Checked:** 2026-11-28  
**Gate:** G15 — NOT VERIFIED  
**Submission advice:** hold this venue-specific route until the handling/editorial office clarifies the scope of the moratorium for this manuscript.

## Current publisher policy

Elsevier's current Computers & Security journal page states that, since early 2024, the journal has a moratorium on submissions featuring AI or ML as significant components. It says that applying AI/ML techniques to system-security or privacy problems will not be considered. The public wording defines a broad boundary but does not give a test for whether a deterministic policy-explanation paper with post-hoc XAI baselines counts as a significant AI/ML contribution.

Official source, checked 2026-11-28: <https://shop.elsevier.com/journals/computers-and-security/0167-4048>

## Manuscript-to-policy mapping

| Manuscript evidence | Fit implication |
|---|---|
| Title: “Inclusion-Minimal Event–Rule Explanations for Intrusion Detection under Versioned Policies” (line 83). | The work is framed as intrusion detection and explanation, within the journal's security domain. The title does not itself decide the AI/ML question. |
| The central formal semantics and evaluator use deterministic, explicit, versioned security policies (Sections 5–8; implementation `src/trace_policy_engine.py` in the public repository, bundled as `code/src/trace_policy_engine.py`). No learned detector is the decision oracle. | This supports an interpretation as formal policy analysis rather than an AI/ML detection method. |
| Section 2.2 is explicitly titled “Explainability and post-hoc XAI in IDS”; it positions LIME and SHAP and says the study evaluates intrinsic, SHAP, and LIME explanations against one policy-decision oracle (lines 254–265). | XAI is a material research component, not incidental background. The tested explainers are AI/ML-associated methods applied to IDS decisions, which may fall within the stated moratorium. |
| Section 6 reports KernelSHAP, LIME, scikit-learn and native-versus-certified explanation comparisons; the Docker experiment reports matched output, cost, sufficiency and minimality (lines 672, 758–943). | This makes the AI/ML-related component experimentally substantive, even though the oracle itself is a symbolic policy engine. |
| The prior editor decision supplied by the authors (9 October 2026) stated that the manuscript fell within the journal's aims and scope and proceeded to substantive review. | This is case-specific evidence that the earlier version was treated as in scope. The letter did not discuss the moratorium or explicitly exempt the revised/new submission. |

## Assessment

The manuscript is neither plainly an ML-based detector nor plainly free of a substantial AI/ML component. Its core guarantee concerns deterministic policy decisions; however, post-hoc XAI methods are directly compared in the problem framing and experiments. The public moratorium text leaves that boundary open. The prior review is relevant evidence, but it does not settle current eligibility for a new submission.

Therefore, G15 remains **NOT VERIFIED**. It would be unsound to claim either an exemption or certain exclusion from the public wording alone. Rephrasing the title or removing words such as “XAI” would not resolve the underlying scientific role of SHAP/LIME in the study.

## Required clarification

Before treating Computers & Security as a viable venue, obtain a written editorial determination based on a short accurate description of the actual manuscript. A concise question is:

> The manuscript studies inclusion-minimal explanations for deterministic, explicit, versioned intrusion-detection policies. It does not use a learned detector as its decision oracle, but it includes substantive KernelSHAP and LIME comparisons as explainer baselines. Does this work fall within the journal's current moratorium on submissions featuring AI/ML as significant components?

No inquiry has been sent. The user-provided editor letter is evidence only for the earlier submission's scope treatment.

## Venue-policy check — 29 November 2026V

Elsevier's official Computers & Security page was rechecked. It states that the journal has a moratorium on submissions featuring AI or ML as significant components and that submissions applying AI/ML techniques to system-security and privacy topics will not be considered. The manuscript makes substantive KernelSHAP and LIME comparisons in its IDS framing and experiments; its decision oracle itself is a deterministic explicit policy. The public rule does not determine whether those explainer baselines make AI/ML a significant component in this case. The earlier submission's aims-and-scope screening is relevant but did not address the moratorium. No written editorial determination has been obtained, so G15 remains NOT VERIFIED and the venue route remains unresolved.

Source: [Elsevier Computers & Security journal page](https://shop.elsevier.com/journals/computers-and-security/0167-4048), checked 2026-11-29.

## Current-policy recheck — 29 November 2026

The official Elsevier journal page still displays the AI/ML moratorium language as of this check. The manuscript's explanatory comparison is substantive: it positions and evaluates KernelSHAP/LIME against the deterministic policy decision oracle. The evidence supports a material eligibility risk, but not a categorical decision about how the editors classify this mixed formal/XAI study. The earlier manuscript passed the journal's aims-and-scope screen before review, which is relevant context but does not explicitly resolve the current moratorium for a new submission.

G15 remains **NOT VERIFIED** pending a written editorial determination. No inquiry has been sent. Removing the terminology while retaining the same experiments would not resolve the scientific policy question.

## Recheck against the current manuscript — 30 November 2026

The current Elsevier journal page still states that submissions with AI/ML as significant components are under moratorium and that applying AI/ML techniques to system-security or privacy topics will not be considered ([official journal page](https://shop.elsevier.com/journals/computers-and-security/0167-4048), checked 2026-11-30). The detailed Guide for Authors link redirects to ScienceDirect, which returned HTTP 403 during this check; the official journal page remains the accessible policy source.

The current manuscript presents a deterministic, explicit versioned policy evaluator as the decision oracle (main text around lines 192–210 and 229–239). It does not use a learned IDS model as its decision source. At the same time, it frames LIME and SHAP in the introduction and has a dedicated subsection on post-hoc XAI for IDS (around lines 201–210 and 299–321); KernelSHAP, LIME, FFA, and Anchors are materially represented in the comparison and experimental results (including matched-output and cost analyses around lines 1030–1090). This makes the AI/ML-related component substantial enough to create an eligibility question even though the central algorithm is a symbolic formal explainer.

**Assessment:** the policy does not make the answer clear for this mixed formal-policy/XAI-baseline manuscript. The earlier submission's successful aims-and-scope screen does not explicitly determine how the current moratorium applies to a new submission. G15 therefore remains **NOT VERIFIED**; the COSE route carries a material desk-screen risk until the editorial office gives a written case-specific determination. No inquiry has been sent. The manuscript has not been edited to conceal this issue, and deleting the baseline names while retaining the same methods would not resolve it.
