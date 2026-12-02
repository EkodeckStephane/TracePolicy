# Local gateway adapter input audit — 2 December 2026

## Scope

This bounded audit covers `src/local_lab_adapter.py::load_gateway_events`: JSONL record shape, session truth mapping, timestamps, HTTP status, labels, and scenario types.

## Findings and changes

- Malformed JSON and non-object records now fail with source location rather than producing incidental attribute errors.
- The truth sidecar must map string session IDs to records. Labels must be binary integer values; scenario names must be strings.
- Timestamps must be finite numeric values. The established line-ordinal fallback remains only for an absent timestamp.
- Session IDs and paths must be strings. HTTP status must be integral; booleans and fractional values are rejected.

## Evidence

`tests/test_local_lab_adapter_validation.py` exercises 23 malformed and valid boundary cases. The focused suite passes **23 tests**. The full repository suite passes **160 tests with 1 optional external-data test skipped** on Windows/Python 3.11.9.

## Limits and disposition

This tests parser-boundary behavior. It does not validate the scientific correctness or representativeness of the hand-authored gateway scenarios, the provenance of the truth labels, or operational effectiveness. G2 remains **NOT VERIFIED**.
