# Continuation addendum — exact artifact blob preservation

The follow-up CI for commit `1a463f9747f8e1b0ed9a0a80607f940409bbb560` failed at the same single manifest entry. Inspection showed that adding a path-specific `-text` rule did not replace the already-staged LF blob. The worktree contained CRLF bytes, while the index still stored LF bytes.

The staged blob has now been explicitly replaced with the exact CRLF artifact bytes under the `-text` rule. `git ls-files --eol` reports `i/crlf w/crlf attr/-text`, and the local frozen-manifest verifier reports **75 files, zero mismatches**. The next CI run will verify that GitHub preserves the binary artifact bytes as intended.

Both workflow attempts passed the full test suite and independent semantic model checker; each failed only at the manifest comparison for this artifact. CI for the corrected blob is pending. G2 remains **NOT VERIFIED**; the overall decision remains **NO-GO**.
