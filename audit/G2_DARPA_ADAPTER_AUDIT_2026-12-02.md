# DARPA adapter input audit — 2 December 2026

## Scope

This bounded audit covers `src/darpa_adapter.py::iter_events`, its event limit, timestamp conversion, and malicious-entity identifiers. It does not establish correctness for all DARPA/CDM schemas or every data-acquisition path.

## Findings and changes

- `max_events=0` previously yielded one row. The adapter now returns an empty iterator without opening the input database or files.
- Negative, boolean, fractional, and string event limits are rejected; zero and positive integers are accepted.
- A missing or null CDM timestamp retains the pre-existing deterministic ordinal fallback. A present boolean, unparseable, NaN, or infinite timestamp is rejected with the source file and record ordinal, rather than silently fabricating event order.
- `malicious_ids` must be a set containing only strings, matching the declared API and preventing incidental `.strip()` failures.

## Evidence

`tests/test_darpa_adapter_validation.py` contains 15 parameterized checks covering the defects and valid controls. On the current Windows/Python 3.11.9 environment, the focused suite passes **15 tests**; the full repository suite passes **137 tests with 1 optional external-data test skipped**.

## Limits and disposition

This is implementation-level evidence for the enumerated boundary cases only. It does not verify the semantic correctness of DARPA event/entity mapping, every CDM version, dataset labels, or downstream experimental conclusions. G2 therefore remains **NOT VERIFIED**.
