# Distributed coordinator input-boundary audit — 2 December 2026

## Scope

This audit covers constructor, observation, receive-time, watermark, and close-source inputs in `src/revision_distributed.py::JournalCoordinator`.

## Findings and changes

- Source collections are checked before sorting; source identifiers must be unique, nonempty strings.
- Policy registries must map exact integer version keys to matching `PolicyVersion` objects. Schedule entries require finite numeric times and integer versions; coercive `int()` conversions have been removed.
- Lateness budgets require finite nonnegative numbers.
- `record()` validates the observation object and field types before storing records. Optional receive times must be finite numeric values.
- Watermarks validate source type, finite nonboolean event time, and exact nonnegative integer sequence fences before changing coordinator state.

## Evidence

The distributed test module now has **32 passing cases**, including 25 malformed-input and state-preservation cases added in this audit. The complete local suite passes **200 tests with 1 optional external-data test skipped** on Windows/Python 3.11.9.

## Limits and disposition

The tests cover input boundaries and rejected-input non-mutation for the asserted cases. They do not prove atomicity for unexpected failures during `_flush()`, robustness against corrupted checkpoints, authentication of source attestations, clock synchronization, or fault tolerance. Existing distributed claims remain scoped to trusted source identity, timestamps, collection, and the tested coordinator. G2 remains **NOT VERIFIED**.
