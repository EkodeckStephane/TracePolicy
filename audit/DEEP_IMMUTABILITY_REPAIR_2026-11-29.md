# Deep input immutability repair — 29 November 2026

## Provenance

- Parent commit: `a21c4bd7d03e584cd7de80496ae0c08f4acce89e` on `revision/cose-2026-review`.
- Working tree: local candidate; not committed or pushed at the time of this report.
- The prior 74-file freeze was copied verbatim to `provenance/FROZEN_PUBLICATION_SHA256_PRE_DEEP_IMMUTABILITY_2026-11-29.txt` before updating its two executable hashes. The original phase-0 `audit/BASELINE_MANIFEST.json` remains historical evidence and is unchanged.

## Defect and repair

A caller-owned list used as a guard comparison operand could be changed after `Guard` construction. In a minimal one-rule replay, that changed the classification from `Violation` to `Gap` while the policy object and version remained unchanged (`version=1`). Direct mutation of `Event.attrs` produced the same class change.

The candidate repair takes recursive defensive snapshots of event attributes, system-state values, guard operands and sequence fields, plus the policy rule collection. List-, mapping- and set-shaped values are copied into mutation-blocking compatible containers; tuples and frozensets are recursively copied. Event, selector, guard, rule and policy scalar fields are type checked. Unsupported custom or mutable values such as `bytearray` and arbitrary caller-defined objects are rejected at construction. This defines a narrower, explicit executable input contract; adapters must convert external values before constructing model objects.

The standalone reproducer is `../../../audit/policy_mutability_probe.py`. Before the repair it observed `Violation -> Gap` for guard and event mutation. After the repair it observed `Violation -> Violation`, isolated caller aliases, and rejected direct mutation. `tests/test_semantics.py::test_nested_policy_event_and_state_values_are_immutable_snapshots` adds regression coverage for nested alias isolation, direct mutation and unsupported values.

## Verification

- `pytest tests -ra`: **74 passed**.
- `scripts/verify_frozen_protocol_v2.py`: **74 entries, 0 mismatches**.
- `scripts/verify_revision_evidence.py`: **PASS**; 120 Docker cases, 32+32 temporal cases and 15 live proofs; saved witnesses checked (1,320 Docker, 896 temporal, 60 live).
- `scripts/independent_semantics_modelcheck.py`: **PASS**, separately coded oracle; 94,160 policy/trace pairs, 1,401,136 retention masks, 71,752 certified alerts, 94,160 indexed comparisons, 188,320 incremental prefix comparisons and 948,160 selector-reduction masks. New JSON result is `audit/independent_semantics_modelcheck_immutability_2026-11-29.json`; the historical model-check JSON was restored byte-for-byte after running the checker.
- `pip check`: no broken requirements.
- `git diff --check`: pass.

The updated active freeze contains these hashes:

| File | SHA-256 |
|---|---|
| `src/trace_policy_engine.py` | `c8947e171b7b9252eafca804226912b0ef6fe698bfcccb2de49f4d1a1275cdf8` |
| `tests/test_semantics.py` | `600ab156d89987bbbf6c6c020353a5465b697e412cb81481f6b1579c763d16e9` |

The updated checker confirms that every active frozen file matches. The pre-repair hash list remains preserved under `provenance/`.

## Scope and decision

This repair addresses mutation through supported model construction paths. Python code that deliberately invokes base-class mutation primitives against private list/dict/set subclasses is outside the ordinary API threat model and is not a security boundary against hostile in-process code. Dataset adapters and serialized witness verification still require audit. The finite checker establishes equivalence only in its generated domain; it does not prove correctness for arbitrary policies.

This candidate has not received remote CI. It does not resolve originality, operational advantage, external generalization, version-differential utility, distributed robustness, or journal fit. Gate G2 remains **NOT VERIFIED** until the exact committed candidate passes CI and remaining API proof obligations are examined. Overall decision remains **NO-GO**.
