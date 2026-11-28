# Continuation addendum — 28 November 2026J

## Sigma versioned-rule replay

The audit resumed from the revision snapshot at commit `05ccb4cf91ea8baeb43617a718a71653c2403b49`; the recorded GitHub Actions run `46178672277` succeeded. A targeted Sigma history screen had identified four unchanged regression samples added before subsequent detection-logic edits. Each sample is linked to the rule whose positive detection it tests.

The four sample files and old/current rule files were re-hashed against their pinned Sigma Git blob IDs. They were replayed with `evtx-sigma-checker-win` v0.8.5 and the pinned `tests/thor.yml` configuration. All eight invocations returned exit code 0 and one match: one match for each pre-change rule and each current rule against its same sample. The machine-readable case record, Git blob IDs, file SHA-256 values, and checker identity are in `audit/SIGMA_PINNED_REPLAY_2026-11-28.json`.

The policy edits examined preserve their attached positive examples. In the reported matched records, the new RDP exclusion value (3389), the four excluded double-extension suffixes, the SQLPS false-positive indicators, and the Msiexec `MsiHandler.dll` exclusion are absent. For Msiexec, the `OriginalFileName` selector correction is not isolated because the `Image` selector also matches. The old and new decisions are identical on all four selected records. The replay verifies a narrow regression property; it supplies no evidence of differential explanation value, independent generalization, analyst utility, or prevalence. It does not meet G8 or G9. The samples remain descriptive, and sample-specific redistribution terms have not been established. The raw EVTX files, checker output containing event contents, and downloaded executable are excluded from the repository handoff and publication package.

## Updated gate decision

G8, G9, and G14 now cite the replay evidence and retain their NOT VERIFIED status. The final decision remains **NO-GO**. G13 remains PASS on the previously completed bibliography integrity/source audit. No manuscript or response claim was changed from this replay; the result is an audit finding and a limitation on what the candidate benchmark can support.

## Next work

1. Pursue an untouched independent holdout or independently authored policy/telemetry set with prespecified old/new versions and held-out examples.
2. Compare TracePolicy fairly with Margrave and generic AXp baselines on the same semantics and task, separating native outputs from common certification/minimization.
3. Establish sample-specific data terms before any raw telemetry redistribution.
4. Continue the reviewer-resolution, formal proof-to-code, distributed/operational, full-clone reproducibility, and target-journal scope audits.

The replay is a completed, bounded audit subtask; it does not close the Sigma benchmark protocol or authorize broader scientific claims.
