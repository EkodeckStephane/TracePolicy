# G2 guard-constructor schema audit — 2 December 2026

## Finding

`Guard.__post_init__` previously converted `seq_actions` directly with `tuple(...)`. A caller passing the likely accidental value `"read"` therefore created the four-action sequence `("r", "e", "a", "d")` instead of receiving a validation error. The same constructor accepted negative `seen_horizon`, `count_horizon`, and `seq_horizon` values; evaluation then silently clamped or replaced them with an effective minimum window. Both behaviors could hide a policy configuration error.

## Correction

- `seq_actions` must now be an ordered `Sequence`; strings, bytes, sets, and `None` are rejected. Lists and tuples remain accepted and are snapshotted as tuples.
- All three horizon fields continue to require exact integer values and now reject negative values. Zero retains its documented/default behavior.
- Added eight regression cases: four invalid sequence domains, three negative horizon fields, and one mutable list snapshot case.

## Verification

- Focused explanation tests: **40 passed** (eight more cases than the 32-test pre-change focused suite).
- Full repository test suite: **84 passed, 0 skipped**.
- Independent semantic model-checker completed with no assertion failures: 94,160 policy/trace pairs, 1,401,136 retention masks, 71,752 alert certificates, 94,160 index comparisons, 188,320 incremental-prefix comparisons, and 948,160 selector-reduction masks. Its scope remains empty initial state.
- Frozen publication protocol v8: **109 files, zero mismatches**.

The first exact-commit CI run (`46871936199`, commit `0dfbd1e`) passed tests, the independent model-checker, and the custom-state audit, then found a cross-platform newline mismatch in the custom-state JSON at the v8 verifier. The generator now forces LF newlines for deterministic Windows/Linux bytes. The corrected manifest and a new exact-commit CI run are pending.

## Scope

This closes only the identified malformed-configuration paths. It does not close all public API malformed-input cases, custom adapter semantics, custom-transition behavior, initial-state explanation extraction, or theorem-to-code coverage. G2 remains **NOT VERIFIED** until those scopes are audited.
