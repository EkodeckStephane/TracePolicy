# G2 explanation-input audit — 2 December 2026

## Finding

The public explanation APIs accepted booleans as integer horizons, treated truthy non-booleans as `relevant_only`, and could compare a fractional `max_units` against the domain size before raising an unrelated runtime-limit error. Invalid traces and policies were not checked at the explanation-domain boundary. `exact_sufficiency_of_selected()` also produced a low-level operand error when callers supplied a list instead of the declared set of unit names.

The pre-change reproducer confirmed acceptance of boolean horizon `True`, boolean-like relevance value `1`, and truthy fractional `max_units=1.5`; a list selection raised an uncontextualized `TypeError`.

## Correction

- The explanation-domain function now validates that the trace is a sequence of `Event` objects and the policy is a `PolicyVersion`.
- `horizon` must be a positive integer and `relevant_only` must be a boolean.
- Both exact explainer/sufficiency entry points require positive integer `max_units` values.
- Selected units must be an abstract set of unit-name strings.
- Validation runs before reference evaluation and enumeration.

## Verification

- Focused explanation suite: **78 passed**.
- Full repository suite: **122 passed, 1 skipped**. The skipped external-dataset test requires `pyarrow`, which is absent in this environment.
- The standalone audit checks 19 malformed inputs and one valid control combination; see `G2_EXPLANATION_INPUT_AUDIT_2026-12-02.json`.

## Limits

This validates only the listed explanation-domain and enumeration controls. Other evaluator, adapter, state, certificate, and formal traceability paths remain unaudited. G2 remains **NOT VERIFIED**; this change does not affect novelty, empirical utility, or generalization claims.
