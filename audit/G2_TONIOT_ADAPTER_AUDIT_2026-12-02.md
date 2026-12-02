# TonIoT adapter input audit — 2 December 2026

## Scope

This bounded audit covers CSV loading, parsed timestamps, Modbus register columns, labels, event construction, and training-normal policy input validation in `src/toniot_adapter.py`.

## Findings and changes

- Missing date/time columns and unparseable or missing dates now produce explicit errors. Invalid rows are no longer assigned ordinal timestamps.
- Event conversion requires a parsed datetime column and required feature/label/type columns.
- Register values must be finite integers; labels must be binary integers. Booleans, fractions, non-finite values, and malformed strings are rejected instead of being truncated or coerced.
- Training-policy derivation validates the input schema and labels before selecting normal rows.

## Evidence

`tests/test_toniot_adapter_validation.py` covers 15 boundary and preservation cases. The focused suite passes **15 tests**. The complete repository suite passes **175 tests with 1 optional external-data test skipped** on Windows/Python 3.11.9.

## Limits and disposition

These tests establish only input-boundary behavior for the adapter. They do not validate the TonIoT data provenance, policy appropriateness, experimental split, or scientific conclusions. G2 remains **NOT VERIFIED**.
