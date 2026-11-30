# Continuation addendum — cross-platform manifest and CI verification

The model-check certificate artifact is preserved byte-for-byte in Git with a path-specific `-text` rule and its exact CRLF blob. The frozen-manifest verifier now passes in both the local Windows worktree and GitHub's Linux runner.

Commit `68ab9dee57c46db8797fafa2931b8c9247b4148d` passed GitHub Actions run `46386148846` on 30 November 2026. All workflow steps passed: the 75-test suite, independent semantic model checker, 75-file frozen-manifest verifier, revision evidence, LIME reproduction, joint and union ablations, composability family, policy differential, generic AXp comparison, and distributed-campaign verifier.

This closes snapshot verification for the certificate-binding implementation. It does not close the full theorem-to-API audit or establish originality, external validity, generalization, or operational utility. G2, G1, G3, G8, G9, and G10 remain **NOT VERIFIED**; the overall decision remains **NO-GO**.
