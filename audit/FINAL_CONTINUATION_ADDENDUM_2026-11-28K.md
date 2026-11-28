# Continuation addendum — 28 November 2026K

## Verification after Sigma replay

The pinned Sigma replay is documented in `audit/SIGMA_PINNED_REPLAY_2026-11-28.json`. Its four positive regression samples matched under both historical and current rules; the finding is limited to preservation of those rule-linked examples. G8, G9, and G14 remain NOT VERIFIED. The final scientific decision remains **NO-GO**.

Local `python -m pytest tests -q` completed successfully. The existing LIME sensitivity reproduction checker also passed: 486 configurations, nine fixture summaries recomputed, and four saved deletion witnesses rechecked against the fresh domain.

The audit commit `606828283af0d09da0c567ddfb6fdbc5c0e5e90b` was pushed to `revision/cose-2026-review`. GitHub Actions run `46185146933` completed successfully; all workflow steps passed, including the semantic model check, frozen-protocol verification, revision-evidence checks, four-config ablations, composability-family check, policy-differential verification, generic AXp baseline, and distributed-campaign verification. The scientific source snapshot remains `05ccb4cf91ea8baeb43617a718a71653c2403b49`; the audit commit adds evidence and gate-register updates without changing the evaluated algorithm or manuscript.

The author-review ZIP was rebuilt after the evidence update. It contains 2,055 entries, with 2,049 manifest-covered files, three submitted-reference checks, zero CRC errors, zero manifest disagreements, and no raw EVTX samples or checker executable. The manuscript, response, and cover letter remain verified at 28, 6, and 1 pages, with no out-of-page text and no undefined references or citations.

## Remaining scientific work

The replay does not supply an independent holdout or a changed-decision case. Continue the search for independently authored traces paired with realistic policy changes, complete a fair comparison against Margrave and generic AXp, and assess whether a policy-specific result or measurable diagnostic utility exists. Preserve the current NO-GO until those gaps and the other open reviewer and reproducibility gates are resolved.
