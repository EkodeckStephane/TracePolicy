# Explanation certificate binding — 29 November 2026

## Change

Serialized explanations now carry SHA-256 fingerprints for the complete ordered policy content and for the trace, horizon, explanation-domain mode, schema version, and declared initial-state contract. `Explanation.from_dict` enforces the certificate schema and binary witness values. `verify_explanation_binding` checks policy version, selected-unit membership, and both fingerprints before a reloaded certificate is used in its declared context.

## Verification performed

- Focused explanation tests: **34 passed**.
- Full local test suite: **75 passed**.
- `pip check`: no broken requirements.
- Independent semantic model checker: 94,160 policy/trace pairs and 1,401,136 retention masks; oracle uses separate transition, guard, selector, and priority logic rather than production evaluator calls.
- A dedicated round-trip test serializes and reloads an explanation, checks every deletion witness against the independent intervention table, and rejects altered trace, policy content under the same version, and horizon.
- Hashes for the modified engine, test, and new model-check certificate are recorded in `FROZEN_PUBLICATION_SHA256.txt`. The prior active manifest is preserved verbatim as `provenance/FROZEN_PUBLICATION_SHA256_PRE_CERTIFICATE_BINDING_2026-11-29.txt`.

## Scope and limits

This adds context binding and round-trip witness checks. It does not establish that every theorem is correctly implemented, that every public mutation path is closed, or that certificates are independently proof-carrying. The model checker is exhaustive only within the finite domain stated in its JSON output. The scientific gate G2 therefore remains **NOT VERIFIED** pending the wider theorem-to-API audit and CI on the resulting commit. Overall status remains **NO-GO**.
