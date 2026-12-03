# Distributed replay atomicity audit — 3 December 2026

## Scope

This follow-up checks state publication when the distributed coordinator's reference evaluator raises during a watermark-triggered replay.

## Correction

Replay now stages prefixes, decisions, and committed IDs and publishes them only after all pending events evaluate successfully. `record()` removes the just-added record/sequence slot if replay fails. `watermark()` removes the newly added fence if replay fails. Previously accepted records and pre-existing fences remain available for retry.

## Evidence

Two fault-injection tests force failure on the first event of a record-triggered replay and on the second event of a watermark-triggered replay. Both assert that no partial prefix, decision, committed ID, cutoff, sequence slot, or new fence is retained. The distributed test module passes **34 tests**; the full local suite passes **202 tests with one optional external-data test skipped** on Windows/Python 3.11.9.

## Limits and disposition

This establishes atomicity for the tested `reference_eval` exception paths. It does not establish crash consistency across process termination during Python state publication or corrupted-checkpoint recovery. G2 remains **NOT VERIFIED**.
