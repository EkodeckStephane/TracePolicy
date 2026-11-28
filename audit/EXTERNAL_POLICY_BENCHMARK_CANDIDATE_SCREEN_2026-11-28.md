# External versioned detection-policy benchmark candidate screen

**Screen date:** 2026-11-28  
**Candidate:** SigmaHQ rule repository and its regression samples  
**Disposition:** promising source for a prespecified policy-evolution study; not yet an admissible independent confirmatory benchmark.

## Frozen source identity

- Repository: <https://github.com/SigmaHQ/sigma>
- Branch: `master`
- Screened commit: `ddf1d4f87fd283513ac1dbf7e178c8a4064047df` (2026-11-28)
- Specification release: Sigma v2.1.0 (latest published release at the screen date; confirmed from the official release endpoint)
- Rule repository license notice: Sigma specification is public domain; rules are subject to Detection Rule License (DRL) 1.1. DRL 1.1 permits use, modification, redistribution and sublicensing subject to attribution, a URI, and license notice when sharing rules; match outputs must retain rule-author attribution. Sample telemetry licensing remains a separate item to verify per artifact.
- Regression-data index at the frozen commit: <https://github.com/SigmaHQ/sigma/tree/ddf1d4f87fd283513ac1dbf7e178c8a4064047df/regression_data>

## Fit to the research question

The official Sigma specification defines event detection rules and a separate correlation-rule format. The latter includes event-count, value-count, temporal and ordered-temporal correlation types with group-by fields and time spans. The Sigma repository also contains regression cases backed by EVTX and JSON/NDJSON samples, and its documented CI checks expected match counts. The public Git history provides versioned rule changes.

These properties make Sigma more promising for realistic detection-rule evolution than the hand-authored Docker policy alone. It offers identifiable rule versions, rule IDs, explicit temporal correlation constructs, and event samples suitable for replay. The documented regression workflow, however, evaluates individual rules against rule-associated samples; it does not provide a differential replay benchmark for correlation rules or interacting policy edits.

## Blocking limitations before admission

1. The regression samples are attached to their rules and selected to verify those rules. Their positive-match expectation creates rule/test coupling and cannot be treated as an untouched external test set.
2. DRL 1.1 requires attribution, source URI and license notice when sharing rule content, and author attribution in match outputs. Any sample telemetry may have separate terms. A benchmark must preserve per-rule metadata and verify each sample's provenance and license before redistribution.
3. Sigma is a format, not a single reference execution engine. Conversion pipelines and backend semantics affect matching. A benchmark must pin the specification version, converter, pipeline, backend/query engine, and time-correlation semantics.
4. TracePolicy's current Python policy semantics are not a Sigma interpreter. An adapter over a restricted subset would need a formal mapping and differential tests against the pinned Sigma engine; otherwise the benchmark measures a new model, not existing Sigma semantics.
5. The Sigma correlation specification warns that backends may support only part of a requested correlation's semantics, including event ordering and time-window handling. Correlation policies operate over event streams and time windows; trace segmentation, window anchoring, ordering, grouping and missing events must be fixed before evaluating policy edits.
6. The documented regression workflow does not establish a ready-to-run temporal-correlation engine over the repository's per-rule samples. A temporal extension needs its own reference implementation and verification against the pinned rule specification.
7. Historical revisions that introduce or update regression cases cannot be paired naively with those same cases. The selection procedure must require event samples committed before the policy change under study and replay each unchanged sample under both versions.
8. A first historical check illustrates this exclusion. For `win_security_susp_scheduled_task_delete_or_disable`, the `info.yml` field gives `date: 2026-03-11`, but Git history shows the EVTX sample and regression metadata were introduced in commit `797bcaebfeecfa154c5b912b3cd1d7ba159da505` on 2026-04-28, the same commit that modified the rule's detection condition and attached the regression test. The embedded/info date therefore does not establish that the sample was available before that policy change. This pair is excluded from the preregistered pre-change sample set. See the [rule-changing commit](https://github.com/SigmaHQ/sigma/commit/797bcaebfeecfa154c5b912b3cd1d7ba159da505) and the [pinned regression-test definition](https://github.com/SigmaHQ/sigma/blob/ddf1d4f87fd283513ac1dbf7e178c8a4064047df/regression_data/rules/windows/builtin/security/win_security_susp_scheduled_task_delete_or_disable/info.yml).

## Prospective selection protocol (not yet executed)

1. Pin a full Sigma repository commit and specification/converter versions; record repository license notices.
2. Build a metadata-only history index of stable/test detection and correlation rules. For each rule ID, enumerate commits changing detection logic or correlation structure; exclude title-only, metadata-only, formatting-only and unsupported backend constructs using criteria fixed before replay.
3. Require at least one unchanged regression sample committed before the rule-change commit. Hash it at its original commit. Do not select cases by whether the old/new decisions differ.
4. Use a pinned native or reference Sigma-compatible engine to evaluate the same pre-existing stream under both policy versions. Preserve all input events; separately define event-retention and rule-edit interventions. Record window boundaries and grouping keys.
5. Compare full event-only, rule-edit-only, naive union and joint event/edit explanations against a shared oracle. Include an independent generic AXp enumerator and report native outputs separately from the certified/minimized outputs.
6. Treat the paired result as a retrospective policy-history benchmark. Keep all tests rule-linked in a separate descriptive stratum. A confirmatory generalization claim requires held-out rule families or telemetry not used to create or revise the tested rules.
7. Publish only permitted identifiers, hashes, derived metrics and scripts; preserve required rule attribution and verify sample-specific terms before packaging source rule text or raw event files.

## Admission decision

**Candidate screen: PASS. Benchmark admission: NOT VERIFIED.** Sigma history and regression assets support a follow-up policy-version study, but rule/test coupling, sample-specific terms, correlation execution, and adapter validity remain unresolved. No experiment, dataset extraction, or generalization result is claimed in this screen.

**Gate effect:** G9 remains NOT VERIFIED; G8 remains OPEN pending sample-term review and clean reproduction; G5 remains NOT VERIFIED. The current study retains its NO-GO status.

## Historical pre-change sample audit (28 November 2026)

A targeted history screen examined eight logic-changing Sigma commits from October–November 2026 and the 38 rule paths changed in those commits. Four rules have a regression sample committed earlier than a subsequent detection-logic change. The exact event blob is unchanged between the sample-addition commit, the parent of the logic-change commit, and the pinned current snapshot; likewise, each rule blob at the sample-addition commit equals its blob immediately before the later change. This establishes temporal precedence for a retrospective policy-history case, not independence: each trace remains the rule's own positive regression sample.

| Rule | Sample commit | Later logic-change commit | Event blob (Git blob SHA-1) | Old/new rule blobs (Git blob SHA-1) |
|---|---|---|---|---|
| `Default RDP Port Changed to Non Standard Port` | `c141859b83eb730ae7bb26ab44577634e722c42c` (2025-11-26; the info date says 2025-10-24) | `570661d13547219831de58aa5ef0c715777549ff` (2026-11-13; adds plain `3389` to the default-port filter) | `26a6abf83c3f1c0e87d1a8c9d9259e5525f19488` | `c7c1c1d026150a80f6901bd49cb5cbd655398a0f` → `6d873d8dfcf970e414a3d8f8ebd850d91de151ed` |
| `Suspicious Double Extension Files` | `583537e26d32f8be724d1a3688f1b11c7f242c38` (2026-09-03) | `860b311ebd1243c82c0e5fb12f59316c2844c43a` (2026-10-12; adds a `.svg.svg` filter) | `5a11d896e0518f70786cc488c0e72505d5f27046` | `aa594cc217ba6b3b123aca1a390df2162e9b9b42` → `c4f7b3359fada44d872602fd6b9787d24bc89556` |
| `Potential In-Memory Execution Using Reflection.Assembly` | `583537e26d32f8be724d1a3688f1b11c7f242c38` (2026-09-03) | `bc3d6b18b61a1d1082035d8681109f058673be7b` (2026-10-21; adds an SQL Server false-positive filter) | `7a4ca73fe48e82335fc84b6446320bf39575871a` | `e34b42e477a07c0652b1c0122a6f82628961466c` → `dce0a25ce625612834c0d9a33372013ecf86351f` |
| `DllUnregisterServer Function Call Via Msiexec.EXE` | `583537e26d32f8be724d1a3688f1b11c7f242c38` (2026-09-03) | `bc3d6b18b61a1d1082035d8681109f058673be7b` (2026-10-21; adds an `MsiHandler.dll` false-positive filter), followed by `45ed57b96940902c4fd15feae8dfc06cde7510c3` (2026-11-04; fixes `OriginalFileName` matching) | `760ce6566f040eede87ca1e57b2364bdefc3d14e` | `142a9acb38448b61a32fca882bc2b2ce972ba322` → `ed633964a015a0feac8aee3649d764b10f102196` |

The 2026-09-03 source commit is `Add regression tests for multiple rules` (PR #6213); the test files are explicitly attached to their corresponding Sigma rules, and the expected output is a positive match. The repository's top-level license names the Sigma specification and rule license but does not separately state terms for regression telemetry. The examples are therefore retained only as candidates for a non-redistributive, descriptive replay until their sample-specific terms are established. No raw trace has been copied into the author-review package.

## Pinned replay execution (28 November 2026)

The four unchanged EVTX files were replayed with the official `evtx-sigma-checker-win` v0.8.5 Windows binary from the NextronSystems `evtx-baseline` release, using the pinned Sigma `tests/thor.yml` log-source configuration. The binary was 8,155,136 bytes (SHA-256 `813fdd73e93dae4659467fd6942861902165b0f92b52daee51412bedce08be61`). Each candidate was run separately with its pre-change rule and its post-change rule against the same EVTX file. The source event and rule files were checked locally against the Git blob hashes shown in the history table above before execution.

| Candidate | Pre-change rule | Post-change rule | Checker result |
|---|---:|---:|---|
| Default RDP Port Changed to Non Standard Port | 1 match | 1 match | exit 0 for both |
| Suspicious Double Extension Files | 1 match | 1 match | exit 0 for both |
| Potential In-Memory Execution Using Reflection.Assembly | 1 match | 1 match | exit 0 for both |
| DllUnregisterServer Function Call Via Msiexec.EXE | 1 match | 1 match | exit 0 for both |

The replay confirms that the examined edits preserve each rule's attached positive regression example. In the reported matching records, the new RDP exclusion value (3389), the four excluded double-extension suffixes, the SQLPS false-positive indicators, and the Msiexec `MsiHandler.dll` exclusion are absent. For Msiexec, the changed `OriginalFileName` selector is not isolated because the `Image` selector also matches. No old/new decision difference was observed. These rule-linked positive examples therefore verify a narrow regression property and do not provide evidence of differential explanation value, independent generalization, analyst utility, or population-level effect. No raw telemetry or downloaded binary is included in the publication package; sample-specific redistribution terms remain unverified.

Primary history links: [regression-sample commit](https://github.com/SigmaHQ/sigma/commit/583537e26d32f8be724d1a3688f1b11c7f242c38), [RDP edit](https://github.com/SigmaHQ/sigma/commit/570661d13547219831de58aa5ef0c715777549ff), [double-extension edit](https://github.com/SigmaHQ/sigma/commit/860b311ebd1243c82c0e5fb12f59316c2844c43a), [dotnet and Msiexec filter edits](https://github.com/SigmaHQ/sigma/commit/bc3d6b18b61a1d1082035d8681109f058673be7b), and [Msiexec selector edit](https://github.com/SigmaHQ/sigma/commit/45ed57b96940902c4fd15feae8dfc06cde7510c3).

## Primary sources

- Sigma rule repository license notice: <https://github.com/SigmaHQ/sigma/blob/ddf1d4f87fd283513ac1dbf7e178c8a4064047df/LICENSE>
- Sigma regression test documentation: <https://github.com/SigmaHQ/sigma/blob/ddf1d4f87fd283513ac1dbf7e178c8a4064047df/regression_data/README.md>
- Sigma rule specification 2.1.0: <https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-rules-specification.md>
- Sigma correlation specification 2.1.0: <https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md>
- Detection Rule License 1.1: <https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md>
