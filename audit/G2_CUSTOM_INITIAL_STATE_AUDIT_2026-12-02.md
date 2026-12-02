# G2 custom-initial-state differential audit — 2 December 2026

## Question

Do `reference_eval`, `StaticIndex.eval`, and `IncrementalEvaluator` agree for a bounded set of nonempty initial states, including after the incremental evaluator truncates retained trace history?

## Method

The executable audit is `audit/G2_CUSTOM_INITIAL_STATE_AUDIT_2026-12-02.py`. It constructs four policies covering state comparisons on `trusted`, `mode`, `event_count`, and `action_count:read`, a two-event sequential guard, selector variation, priority, and conflicting effects. For each policy it checks 12 initial states (`event_count` 0–2, both values of `trusted`, and `mode` in `safe`/`restricted`) against every read/write trace of length 1–4. The incremental evaluator uses a retention horizon of two events, so longer traces exercise truncation while state accumulates from the initial state.

At each prefix, the audit compares the reference result to the indexed and incremental results; it also replays the incremental evaluator's retained suffix with its current state. The comparison fields are alert class, decision, and top rule IDs. The run writes machine-readable results to `audit/G2_CUSTOM_INITIAL_STATE_AUDIT_2026-12-02.json`.

## Results

- 4 policies × 12 initial states × 30 traces = 1,440 policy/state/trace cases.
- 4,704 reference-versus-index prefix comparisons.
- 4,704 reference-versus-incremental prefix comparisons.
- Retained-suffix replay checked at all 4,704 prefixes.
- **0 mismatches.**

## Interpretation and limits

This is bounded differential evidence that the three evaluators agree on the tested stateful semantics and that truncating the retained trace does not change these tested decisions when the accumulated state is retained. It does not prove equivalence for all `SystemState` values, guards, policies, event types, or transition functions. It does not cover custom transition functions, malformed inputs across all public APIs, explanation extraction with a nonempty initial state, adapter-specific semantics, or the full theorem-to-code mapping. G2 therefore remains **NOT VERIFIED**.

## Reproduction

From the repository root, run:

```text
python audit/G2_CUSTOM_INITIAL_STATE_AUDIT_2026-12-02.py
```

The script exits nonzero if any mismatch is found.
