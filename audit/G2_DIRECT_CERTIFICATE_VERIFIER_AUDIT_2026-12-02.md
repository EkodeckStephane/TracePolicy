# G2 direct certificate verifier audit — 2 December 2026

## Scope and starting point

This audit continues from candidate commit `08a6d8821e9f37d47ee789a0734299ddea6f20c9` on `codex/g2-immutable-container-hardening`. It examines the public certificate-verification boundary in `src/trace_policy_engine.py`; it does not claim complete API, adapter, initial-state, or theorem-to-code coverage.

## Finding

`Explanation.from_dict()` enforces field types and the certificate schema. The public `verify_explanation_binding()` and `verify_explanation_certificate()` functions also accept `Explanation` instances constructed directly through the public dataclass constructor. Before this change, those paths did not repeat the schema checks. Malformed direct instances could reach set/mask operations and raise exceptions; in particular, Python booleans compare equal to integers, so weak checks could also admit values that the serialized schema rejects.

## Correction

- Added `_validated_explanation()` to route both decoded and directly constructed instances through `Explanation.from_dict()` validation before verification.
- Both public verifiers now return `False` for a non-certificate object or an invalid certificate shape.
- The semantic certificate verifier checks witness bits with exact integer type (`0` or `1`) and catches malformed-shape/type errors at the verifier boundary.
- Added regression coverage for a null object, unhashable and boolean event positions, malformed rule IDs, boolean unit counts, and boolean witness bits.

No manuscript or scientific claim was changed: this is an implementation-integrity correction, not evidence of novelty, utility, or generalization.

## Verification

- Targeted `tests/test_revision_explanations.py`: **29 passed**.
- Full local test suite: **73 passed, 1 skipped**. The skipped test requires `pyarrow`, which is absent from this local interpreter.
- Independent semantic model checker completed against the modified engine and wrote `audit/independent_semantics_modelcheck_2026-11-26.json`: 94,160 policy/trace pairs, 1,401,136 retention masks, 71,752 alert certificates, 94,160 index comparisons, 188,320 incremental-prefix comparisons, and 948,160 selector-reduction masks. All assertions completed; the run covers semantics under an empty initial state, not malformed certificate objects or all supported API paths.
- Frozen publication protocol v6 verifier: **101 files, zero mismatches**. The v5 manifest and verifier remain preserved; v6 admits only the engine, its regression test, and the workflow changes, plus the new verifier and manifest builder.
- `git diff --check`: passed.
- Remote CI has not yet run for this uncommitted candidate.

## Residual G2 gaps

G2 remains **NOT VERIFIED**. Remaining evidence is needed for malformed inputs throughout the public constructors and evaluator, update and adapter paths, nonempty/custom initial-state semantics, concrete-container compatibility for external callers, independent certificate validation across the entire declared domain, and the complete theorem-to-code traceability. The model checker has a stated empty-initial-state scope and cannot close those gaps.

## Follow-up: update lineage and streaming failure atomicity

A second audit of the incremental public API found that `update_policy()` accepted a higher-version policy with a different `pid`, while `version_history` records only integer versions. It also found that `push()` appended an unvalidated stream entry before transition/evaluation, so `push(None)` raised after corrupting the retained trace. A valid event could likewise leave partially advanced state if evaluation failed after the mutation.

The follow-up candidate now requires an actual `PolicyVersion`, preserves the policy identifier across version updates, checks that stream entries are `Event` instances before processing, evaluates against prospective trace/state, and commits those values only after evaluation succeeds. Regression tests check rejection of cross-policy updates and ensure invalid events or forced evaluation errors leave trace, state, and discard counts unchanged.

- Targeted explanation/update tests: **32 passed**.
- Full suite: **76 passed, 1 skipped** (`pyarrow` unavailable).
- Independent semantics model checker completed: 94,160 policy/trace pairs, 1,401,136 masks, 71,752 certificates, 188,320 incremental-prefix comparisons, and 948,160 selector-reduction masks; no assertion failed.
- Frozen publication protocol v7: **103 files, zero mismatches**; `git diff --check` passed.
- At the time this report was prepared, the follow-up changes awaited exact-commit remote CI. The preceding remotely verified revision was `5ab999cb1a3858c0e05f4bacf35e5dbd4b2d885b`, CI run `46862968446` passed.

This follow-up remains bounded implementation evidence. It does not resolve the broader G2 gaps listed above or support a scientific novelty claim.

## Decision

This correction resolves one narrow verifier-boundary defect locally. It is not sufficient to change G2's gate status or the overall NO-GO decision. The candidate requires exact-commit CI after the v6 snapshot is committed and pushed; remaining G2 subscopes still need separate audits.
