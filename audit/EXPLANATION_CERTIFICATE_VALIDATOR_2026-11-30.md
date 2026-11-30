# Explanation certificate validator — 30 November 2026

## Change

Added `verify_explanation_certificate` as a semantic check on top of `verify_explanation_binding`. It verifies that the reported target is the factual alert class, the selected core is exactly sufficient over the declared intervention domain, the declared universe size is consistent, and the certificate contains exactly one witness for every retained unit. Each witness must retain the other core units, release its named unit, assign every domain coordinate, and produce a class different from the target. `Explanation.from_dict` now rejects malformed types without coercing them, including fractional witness bits and string-valued event positions. Since serialized rule IDs must be nonempty strings, `Rule` and `PolicyVersion` now enforce nonempty identifiers at construction so the producer and loader share one input contract.

The existing independent semantic model checker remains a separate evidence path; this API verifier itself calls the production reference evaluator and is not described as an independent implementation.

## Verification

- Focused explanation tests: **27 passed**.
- Full local test suite after strict-schema and identifier cases: **76 passed**.
- Frozen-publication manifest: **75 files, zero mismatches** after updating the implementation and test hashes.
- Adversarial cases reject a witness with its released unit retained, a missing witness, a wrong target class, fractional bits, string-valued positions, empty policy/rule identifiers, and the previously covered changed trace/policy/horizon bindings.

## Limits and gate status

The semantic API verifier is bounded by the existing exact sufficiency backend and its 18-unit ceiling. Witness checks show necessity of each selected unit, while the exhaustive sufficiency check establishes the returned core's sufficiency within the declared domain. External mathematical review of all theorems, update/version paths, selector reduction, and unsupported states remains open. The local tests do not close G2; the overall scientific decision remains **NO-GO** pending exact-commit CI and the wider proof-to-code audit.
