# G2 input-schema audit — 2 December 2026

## Finding

The public constructors accepted non-finite event timestamps and policy creation times. `Event.malicious` accepted `True` because Python treats booleans as integers. `IncrementalEvaluator` converted retention horizons with `int(...)` and used truthiness to select a default, so fractional, textual, boolean, and negative values could be silently truncated or clamped.

The pre-change reproducer confirmed all five behaviors: NaN timestamp accepted; boolean label accepted; infinite creation time accepted; retention `1.9` became `1`; and retention `-4` became the policy minimum `1`.

## Correction

- Event timestamps and policy creation times reject NaN and positive/negative infinity.
- Malicious labels accept only exact integer values or `None`; booleans are rejected.
- A supplied retention horizon must be an integer, not a boolean, and nonnegative. `None` selects the policy-required horizon; zero preserves the previous effective minimum-horizon behavior; a larger valid integer is retained.

## Verification

- Focused explanation tests: **59 passed**.
- Full repository suite: **103 passed, 1 skipped**. The skipped external-dataset test requires `pyarrow`, which is absent in this environment.
- The standalone audit checks 12 malformed inputs and two valid retention cases; its machine-readable output is `G2_INPUT_SCHEMA_AUDIT_2026-12-02.json`.

## Limits

This closes only the inspected timestamp, label, and retention-horizon paths. It does not audit every constructor, state value, adapter, custom transition, or theorem-to-code dependency. G2 remains **NOT VERIFIED**; no scientific claim or gate tally changes from this bounded correction.
