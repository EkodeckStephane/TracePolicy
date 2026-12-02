# Continuation addendum ? 2 December 2026P

## G2: public-input and CSV-adapter corrections

The branch `revision/cose-2026-review` now points to `88ddf00fad4748ec3ef6a3a558049a8b16b914af`. Three scoped implementation issues were addressed across commits `0dfbd1e`, `e4ec973`, and `88ddf00`: string values passed as `seq_actions` silently became character-by-character sequences; negative guard horizons were silently coerced to effective windows; and policy CSV serialization dropped guards that its schema could not represent. The latest correction makes the CSV writer fail closed for unsupported guards and metadata, validates row consistency and markers, and preserves the known DARPA fallback guard.

The nonempty-state differential audit covered four policies, 12 initial states, 30 traces per policy/state, and 4,704 prefixes. Reference/index and reference/incremental comparisons each produced zero mismatches; retained-suffix replay also matched at every prefix. The CSV reproducer demonstrated the legacy semantic change `Gap` ? `Violation` for a one-event trace when a sequential guard was lost. The corrected saver refuses that lossy policy. The archived DARPA policy loads as 79 rules with its fallback guard preserved.

Exact GitHub Actions run `46871936199` initially failed only at the v8 frozen-manifest check because the audit JSON used platform-dependent newlines. Explicit LF output fixed the reproducibility defect; run `46873145557` passed on `e4ec973`. The subsequent complete run `46874366978` passed on `88ddf00`, including 90 tests, the independent model checker, both G2 audit scripts, v9 manifest verification (114 files, zero mismatches), all configured ablations and differential experiments, the generic AXp baseline, and the distributed-campaign verifier.

These checks strengthen bounded implementation/reproducibility evidence; they do not close every public API or adapter path, prove all declared semantics, or establish scientific novelty. G2 remains **NOT VERIFIED**. Overall status remains **NO-GO**, with **6 PASS / 10 NOT VERIFIED / 0 FAIL**.
