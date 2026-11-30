# Corrected descriptive analysis specification v2: paired policy-difference certificates

**Specification date:** 30 November 2026, after invalidating the initial protocol/run for a window-length reporting mismatch
**Corpus:** the existing 30 frozen Docker local-lab streams with input hashes recorded at run time
**Scope:** exploratory retrospective characterization; not an independent holdout, causal attribution, population-prevalence estimate, or novelty test

This specification was written after the first run's outputs had been inspected. The correction clarifies actual startup-window lengths and assignment counts; version 2 is therefore a post hoc exploratory correction, not a confirmatory preregistration. The first run remains preserved and explicitly invalidated for its reporting mismatch. No inferential success threshold is used.

## Question

Across every available suffix window in the frozen streams whose decision changes under one of the three specified policy edits, what are the complete inclusion-minimal certificates that preserve the exact ordered pair of old-policy and updated-policy decisions? Do the previously reported first-difference examples describe the certificate structures in this finite corpus?

The unit of enumeration is an **operation-window pair**. A window affected by two edits appears once for each operation. The archived operation-specific reference counts are 604, 693, and 179; their sum is not a count of unique windows.

## Frozen inputs and selection

- Reuse the same 30 truth/access stream pairs, baseline policy, maximum horizon of five, and three edits defined in `experiments/revision_policy_evolution.py`.
- Re-enumerate each available suffix window in sorted file and event order. At stream index `i`, its length is `n=min(5,i+1)`; startup windows are kept with their actual available events.
- Include a window exactly when the reference evaluator returns different alert classes under the old and updated policy.
- Do not filter or choose cases using attack labels, scenario labels, certificate sizes, or certificate outcomes.
- Require counts 604, 693, and 179 respectively. A mismatch stops the analysis.
- Keep overlapping windows as separate operation-window contexts.

## Intervention and certificate semantics

For a window containing `n` available event positions, enumerate `2^(n+1)` assignments. The first `n` bits retain or neutralize each available event identically in both policy branches. The final bit retains the specified update in the new-policy branch; neutralizing it reverts that branch to the old policy. The target is the factual ordered pair `(old decision, updated decision)`.

Enumerate every inclusion-minimal subset of factual coordinates that universally preserves this ordered pair over every assignment to unretained coordinates. For each retained coordinate, store one assignment after its deletion that changes the ordered pair. Preserve all alternative minimal certificates.

## Prespecified descriptive measurements

For each operation and pooled operation-window pairs, report:

1. Operation-window pair count and actual window-length distribution.
2. Assignment-count distribution and complete minimal-family counts.
3. Minimum, median, and maximum number of alternative certificates per pair.
4. Minimum, median, and maximum certificate cardinality and retained event positions.
5. Fraction of certificates retaining the current event position (the last available position, `e:n-1`).
6. Fraction retaining the edit coordinate and fraction using fewer than all available event positions.
7. Verification status for every family and deletion witness.

Report exact finite-corpus counts. Do not compute population confidence intervals or treat overlapping windows as independent observations. No favorable novelty threshold is defined.

## Verification criteria fixed before the corrected run

- Per-operation changed-window counts equal 604, 693, and 179.
- Every case records `n=min(5,i+1)`, exactly `2^(n+1)` assignments, and a factual pair matching the old/new evaluator outputs.
- Every stored certificate is sufficient over its entire case-specific truth table; all alternative minimal certificates are enumerated.
- Each retained unit has a deletion counterexample and no proper subset is sufficient.
- An independent exhaustive verifier reconstructs every case/family and checks every witness.
- Every certificate retains the edit coordinate under the specified reversion semantics. This is a consistency invariant implied by target construction, not a discovery.
- Reported aggregates are recomputed independently from case-level records.

Any failed criterion invalidates the affected run pending diagnosis. A successful run establishes exact characterization only for these selected, retrospective decision-changing contexts and the declared evaluator. Because the first run was inspected before this correction, the version 2 outputs remain exploratory rather than confirmatory.

## Interpretation limits

The corpus reuses one hand-authored policy and familiar local-lab streams; selection conditions on a decision change. The ordered-pair target is a multi-class AXp over an induced Boolean evaluator, and the pilot already shows that generic minimal-sufficiency machinery can represent it. This extension characterizes a finite cohort; it cannot establish novelty, external generalization, real-world update frequency, analyst utility, or superiority to semantic policy-differencing methods.

## Output location

Use only `results/revision/policy_evolution_differential_full_v2/`. Preserve the prior run and its invalidation note unchanged. Record source, verifier, and input hashes in a protocol manifest.
