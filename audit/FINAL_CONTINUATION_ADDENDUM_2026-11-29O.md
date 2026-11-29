# Continuation addendum O â€” 29 November 2026

## Phase 0: current reference point

- Local revision worktree: branch `codex/restore-temporal-position-regression`, HEAD `8d7bd5479f5972a09a18c39f7ee3710f0e5fc762`.
- GitHub's designated `revision/cose-2026-review` branch points to the same commit.
- GitHub Actions run `46187792562` is completed successfully on that exact SHA.
- The local worktree contains uncommitted audit updates; the passing CI run verifies the remote commit, not these current local audit edits.
- The earlier Phase 0 baseline remains historically tied to commit `37221772b808afb429f246b8793edf78e95f2819`. This increment does not misrepresent it as a fresh full-suite rerun. The current commit's successful CI is recorded as repository-level verification; the 26 November full local test evidence remains attached to its original commit and environment.

## External validation follow-up

The official LID-DS 2021 share was screened for smaller individual scenario archives. CVE-2014-0160 (391.91 MB) and CVE-2012-2122 (677.70 MB) were selected by size, before looking at any new evaluation outcome. The two files are not present at the expected local paths and neither has been evaluated. A browser-side download attempt did not yield a local artifact that can be hash-checked or analyzed.

The current evaluator is not a drop-in multi-scenario runner: `recording_entries()` hard-codes the CVE-2020-23839 directory layout, the CLI has no scenario selector, and the frozen protocol names that scenario explicitly. The archive layout of the two prospective ZIPs must be examined first; then a parameterized adapter can be implemented and independently checked against the existing scenario before any new outcomes are examined. G8 remains **NOT VERIFIED**. This extension would establish cross-scenario replication within the LID-DS family, not broad independent dataset generalization.

## Preprint citation constraint

The project policy was tightened to exclude unpublished preprints from every submitted component: article, supplement, response, and cover letter. The published article or proceedings version is checked directly when one exists. An unpublished preprint remains an internal novelty lead only; a potentially material collision keeps originality unresolved rather than being omitted from internal review. A targeted search of the submitted manuscript source, bibliography, reviewer response, and cover letter found no preprint citation markers; the previous source-level bibliography audit recorded zero unreviewed preprints.

The scientific distinction is that an unpublished preprint has not undergone conventional journal/proceedings peer review and may change or contain errors. Elsevier's guidance says citations should generally be peer-reviewed, but this audit found no basis for a universal claim that all Q1 journals prohibit preprint citations. The stricter exclusion here is the authors' project requirement. See `audit/PREPRINT_CITATION_POLICY.md` and `audit/PREPRINT_POLICY_REVIEW_2026-11-29.md`.

## Decision and next actions

Overall decision remains **NO-GO**. No scientific gate was upgraded. Next: acquire and hash the two selected scenario files; inspect their internal split/recording layout; adapt and verify the staged evaluator without changing thresholds or exposing test labels during fitting; run per-scenario predictions and explanation analyses; reconcile the new outputs with G8, the claim-evidence matrix, the manuscript, and the reviewer response. In parallel, continue the unresolved published full-text comparison and policy-specific novelty analysis.

