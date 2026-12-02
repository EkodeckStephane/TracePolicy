# G2 policy CSV round-trip audit — 2 December 2026

## Finding and impact

The CSV adapter represented only empty guards and one reserved DARPA fallback guard, but `save_policy_csv()` previously accepted arbitrary policies and discarded all other guard fields. A reproducer used a deny rule selected on `connect` with guard `read` followed by `connect`: the original one-event `connect` trace produced `Gap`, while the legacy CSV reload produced `Violation`. The serialized policy therefore changed its decision semantics.

## Correction

The adapter now rejects policy guards it cannot represent before writing a file. It validates policy type, nonempty rule sets, the default-only `created_at` value, the reserved fallback rule/guard pairing, CSV column schema, homogeneous policy ID/version, integer version and priority fields, and exact binary fallback markers. The CSV still preserves the existing DARPA artifact schema; the currently archived artifact remains readable.

## Verification

- The focused suite now has **46 passing tests**, including supported guard round trips, rejection of lossy serialization, creation-time loss prevention, inconsistent row metadata, and invalid fallback markers.
- The full local suite passes with the adapter changes; the authoritative exact-commit CI result remains pending.
- The historical `results/raw/rq5_darpa_policy_rules.csv` loads as 79 rules, policy version 1, with the non-stutter fallback guard preserved.
- The stand-alone audit script reproduces the legacy `Gap` → `Violation` semantic change and verifies that the current saver refuses that unsupported sequential guard; it also confirms hash-preserving round trips for the supported empty/fallback guard forms.

## Limits

The old CSV schema contains no general guard serialization. An unversioned legacy file produced from an arbitrary guarded policy cannot reveal which guard was previously discarded. The correction prevents future loss through this saver and audits the known DARPA artifact; it does not certify unknown third-party CSV provenance. This adapter finding adds bounded G2 implementation evidence, not novelty or generalization evidence. G2 remains **NOT VERIFIED**.
