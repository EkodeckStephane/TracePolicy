# Continuation addendum - 28 November 2026H

## Reference audit closure

The bibliography now contains 67 entries and 48 DOI-bearing entries. All 67 citekeys have matching registry records and a source entry with a documented verification basis. The registry checker reports:

- 67/67 BibTeX-to-registry key matches;
- 48/48 DOI field matches;
- no registry references without source evidence;
- no unadjudicated Semantic Scholar publication-year mismatches;
- no unreviewed-preprint markers in `manuscript/references.bib`.

The 15 Semantic Scholar year/version differences were adjudicated against publisher, proceedings, or institutional publication records. Four special cases are explicitly separated from ordinary year corrections: Aho's DOI lookup returned an unrelated ACM record; the official ACM DOI page supports the 1975 article metadata. Alibi's documentation title search returned a related 2021 scholarly article; the actual cited Seldon documentation is checked on the official documentation site. Cooper and Amgoud's final proceedings year is 2023 despite Semantic Scholar's 2024 record. Ignatiev et al.'s final AAAI-19 proceedings year is 2019 despite an earlier prepublication record. The ACM landing page for Sekar et al. returned HTTP 403; the publisher DOI and author manuscript/proceedings citations were cross-checked and that access limitation is recorded in the registry.

The bibliography includes peer-reviewed journal and proceedings articles, official dataset/software documentation, and publisher or institutional records as relevant. It contains no cited unreviewed preprint. In particular, conference-hosted prepublication PDFs for cited USENIX works are not used as the cited version; the bibliography points to the published proceedings record.

The source audit also corrected the exact Elsevier title of Forgy's Rete article, repaired the Galli author accent in BibTeX, expanded Sekar et al.'s proceedings title, and completed the DOI, page range, and official URL for the authors' 2026 IJCA article.

## Sigma benchmark protocol cleanup

The internal Sigma candidate screen contained duplicate prospective-protocol items: the explanation comparison and retrospective-versus-confirmatory distinction appeared twice. Those duplicates were removed, leaving seven unique steps. The key admission conditions are unchanged: samples must predate the rule change they are replayed against; rule-linked regression examples remain a separate descriptive stratum; sample-specific terms and the pinned engine/adapter semantics must be checked; and the corpus cannot count as an untouched confirmatory holdout without independent rule families or telemetry.

A Git-history check of one candidate confirms why the temporal admission gate matters. For `win_security_susp_scheduled_task_delete_or_disable`, `info.yml` reports a sample date of 2026-03-11, while the EVTX sample and regression metadata were committed on 2026-04-28 in the same commit that changed the detection logic and added its regression-test reference. The sample is excluded as a pre-change trace for that change; the metadata date alone is insufficient. The candidate screen records the pinned commit links and the exclusion. This is one provenance check, not a census of Sigma rule history, and no runtime replay was run.

A subsequent targeted history screen covered eight logic-changing commits and 38 changed rule paths. It identified three additional eligible pre-change event files (double-extension, PowerShell reflection assembly, and Msiexec DLL), in addition to the RDP-port case. For each, the event blob SHA-1 is identical at its sample commit, the parent of the later logic edit, and the pinned current snapshot; the rule blob is identical from the sample commit to that parent and changes in the edit commit. Full paths, commit IDs, and blob hashes are in `audit/EXTERNAL_POLICY_BENCHMARK_CANDIDATE_SCREEN_2026-11-28.md`. These are still positive regression samples attached to their rules, so they support only descriptive history cases. The Sigma repository license does not separately specify telemetry terms; no sample bytes were redistributed. No runtime replay was run because the pinned Sigma regression toolchain is not installed in this environment.

## Newly surfaced direct prior work from the authors

The official IJCA record and abstract for the authors' July 2026 article were checked. It already describes workflow mining, rule-based intrusion detection, and explanation methods for constrained IoT environments. The manuscript and cover letter now state this prior overlap explicitly and delimit the present formal object: universal sufficiency and inclusion minimality over observed event positions plus version-bound rules, with deletion witnesses. The distinction is a formalization and certification object; its independent diagnostic utility remains unproven. This transparency does not resolve the central novelty concern.

## Updated decision

G13 is now **PASS** for reference identity and bibliographic metadata based on the 67-entry source registry and integrity check. The overall decision remains **NO-GO**: G1 and R1.18 remain NOT VERIFIED/OPEN; G3 and G4 lack demonstrated policy-class value beyond generic AXp; G8 lacks an untouched independent confirmatory holdout; other gates also remain open. The article and its cover letter now disclose the authors' 2026 related publication and the residual evidence gap.

Next actions remain: pursue a policy-specific result or independent diagnostic-utility experiment; complete the fair comparison against Margrave and generic AXp; finish reviewer items and open gates; then rerun the adversarial scientific review and reproducibility audit.


## Final continuation ? preprint policy, style pass, and package refresh

A preprint is a manuscript that has not undergone peer review; that distinction matters when weighing scientific evidence. Publisher guidance does not impose a universal ban on citing preprints: Elsevier's general instructions direct authors to the target journal's own guide, and a journal-specific rule must be checked. As a conservative choice for this submission, the bibliography and manuscript cite no unreviewed preprint. The temporal-trace preprint remains an internal search lead, explicitly marked as unreviewed, and is not used as validated evidence. This preserves awareness of a possible collision while grounding the article's claims in published work.

Two remaining stylistic contrasts in the manuscript were rewritten positively while retaining the scope limits: the Modbus finding is described as a restricted-observable stress case, and index results are tied to candidate selectivity and the workloads where measured speedup applies. Manuscript rebuild and final PDF verification pass: 28 pages, no out-of-page text, zero undefined references/citations; the response has 6 pages and the cover letter 1 page.

Reference status remains 67/67 entries source-verified, 48/48 DOI fields matched to the registry, zero unadjudicated Semantic Scholar year discrepancies, and zero unreviewed preprints cited. The overall scientific decision remains NO-GO because originality and several empirical and reproducibility gates remain unresolved. The source snapshot is the recorded baseline commit; working-tree changes are not committed or pushed.


## GitHub snapshot and fresh verification

The designated remote branch was checked at `042883886709c2bee0d6d558a605ad3f88511e77`; Actions run `46152114901` passed all workflow steps. The archived Python 3.11.9 environment passed all 68 unit tests locally. The LIME reproduction checker passed all 486 configurations and four saved deletion witnesses on the exact remote snapshot. Its scope is reproducibility on the same fixtures and implementation.

The author-review package code and remote repository match all nine shared `src/` files and all 41 shared experiment scripts. The broader source/result trees still differ: one shared test file, three scripts, the formal specification, and result/visualization artifacts require reconciliation. G11 and G12 therefore remain NOT VERIFIED; archive integrity is not equivalent to a clean-clone scientific reproduction.

A prior continuation paragraph describing the preprint as cited referred to an intermediate draft and is superseded. The current article source and bibliography contain no unreviewed preprint. It remains an internal search lead only.


## Response wording and latest PDF check

The response now identifies the SACMAT contribution through its peer-reviewed proceedings status and scope designation. An unnecessary contrast with preprints was removed. The response was regenerated and compiled; the complete PDF check passes at six pages, with 18 reviewer points, no overflow, and zero undefined references/citations. Current response SHA-256: `f1ce8701423ca9bcbef687d8e99c2af2efa364e5d309b990ebc9dd920c78814f`.


## Regression coverage correction and CI closure

The public branch had lost a regression test that checks whether neutralized events retain their original temporal position and whether policy evaluation preserves both alert class and selected ALLOW/DENY decision. These checks are restored. Commit `59a70e7332ce4f613990b2a4748114395e4b6df6` added the test coverage; its first CI run detected that the frozen publication manifest still carried the old test-file hash. The manifest was corrected in commit `9bee35b4835b8a7079c934b802756ceb21447554`. Local verification now passes all 69 tests and the 71-entry frozen-file check. GitHub Actions run `46177171313` on the corrected commit passed the complete workflow. The latest repository commit and CI run are updated in the structured gate file.

This closes the test omission and freeze-hash inconsistency. The mathematical and scientific gates remain NO-GO as described above.


## Restricted-class composability result

An exhaustive parametric family was implemented under the actual TracePolicy evaluator for the indicator `x_B AND OR_i(x_Ai AND r_i)`. With two to five guarded-deny alternatives, all 2,720 retention assignments and all 54 separate-core pairings were checked. The result matches the closed form: only branch-matched event/rule core unions are sufficient; crossed pairings fail, with the failure proportion increasing from 1/2 to 4/5 across the tested family. The exact outputs and proof are recorded in `audit/COMPOSABILITY_CLASS_CHARACTERIZATION_2026-11-28.md`; the reproducible script and JSON result are included in the handoff package.

This sharpens the counterexample into a restricted-family characterization, but the function is a monotone-DNF instance adjacent to generic AXp theory. It does not establish novelty, real-world prevalence, operational usefulness, or broader policy-class coverage. The existing 239-case Docker sample still has 335/335 sufficient unions. G3 and G4 therefore remain NOT VERIFIED, and the overall decision remains NO-GO. The new script, deterministic output, audit note, workflow step, and frozen-file hashes passed local checks: 69 tests and 74 frozen publication files with zero mismatches. GitHub Actions run 46178672277 on commit 05ccb4cf91ea8baeb43617a718a71653c2403b49 completed successfully. The refreshed author-review bundle contains 2,051 entries, 2,045 manifest-verified files, zero CRC errors, zero manifest disagreements, and three checked submitted references; SHA-256 is recorded in the sibling `bundle_info.json`. The result has not yet been integrated into the manuscript.
