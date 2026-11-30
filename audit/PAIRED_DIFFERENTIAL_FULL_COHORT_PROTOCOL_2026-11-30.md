# Preregistered descriptive extension: paired policy-difference certificates

**Freeze date:** 30 November 2026
**Corpus:** the existing 30 frozen Docker local-lab streams, with the exact input files hashed at run time
**Scope:** exploratory retrospective characterization; not an independent holdout, causal attribution, population-prevalence estimate, or novelty test

## Question

Across every five-event window in the frozen streams whose decision changes under one of the three already specified policy edits, what are the complete inclusion-minimal certificates that preserve the exact ordered pair of old-policy and updated-policy decisions? Do the three first-difference examples already reported describe the range of certificate structures in this corpus?

The unit of enumeration is an **operation-window pair**. A window affected by two policy edits is counted once for each operation. The known counts 604, 693, and 179 are operation-specific reference counts, not 1,476 unique windows.

## Frozen inputs and selection

- Reuse the same 30 truth/access stream pairs, baseline policy, horizon of five, and three edits defined in `experiments/revision_policy_evolution.py`.
- Re-enumerate every suffix window in sorted file and event order for each edit.
- Include a window exactly when the reference evaluator returns different alert classes under the old and updated policy.
- Do not filter, stratify, or choose cases using attack labels, scenario labels, certificate sizes, or certificate outcomes.
- Require the per-edit operation-window counts to match the already archived counts: 604, 693, and 179. A mismatch stops the analysis for investigation.
- Keep overlapping windows as separate units; they are distinct observed decision contexts.

## Intervention and certificate semantics

For a window with `n=5` event positions, enumerate the complete `2^(n+1)=64` assignment space. The first five bits retain or neutralize each event position identically in both policy branches. The final bit retains the specified update in the new-policy branch; neutralizing it reverts that branch to the old policy. The target is the factual ordered pair `(old decision, updated decision)`.

Enumerate every inclusion-minimal subset of factual coordinates that universally preserves this ordered pair over all assignments to unretained coordinates. For each retained coordinate, store one assignment after its deletion that changes the ordered pair. Preserve all alternative minimal certificates.

## Prespecified descriptive measurements

For each operation and for the pooled operation-window pairs, report:

1. Number of operation-window pairs analyzed.
2. Number of complete minimal certificates and alternative-family counts per pair.
3. Minimum, median, and maximum certificate cardinality.
4. Number of retained event positions per certificate, including the fraction of certificates retaining the current event position `e:4`.
5. Fraction of certificates retaining the edit coordinate.
6. Fraction of certificates using a strict subset of the five event positions.
7. Verification status for all generated families and deletion witnesses.

Report exact finite-corpus counts. Do not compute population confidence intervals or interpret overlapping windows as independent observations. Do not define a favorable novelty threshold after observing outputs.

## Verification criteria fixed before execution

- All three operation-window counts equal the archived counts above.
- Every factual ordered pair equals the result of the unmodified old and updated policies.
- Every stored certificate is sufficient over all assignments in the 64-row table.
- No proper subset is sufficient; each one-coordinate deletion has a stored counterexample.
- The independent exhaustive verifier reconstructs the full family for every operation-window pair and validates every deletion witness.
- Each certificate contains the edit coordinate under the specified reversion semantics. This is a consistency invariant implied by the target construction; it is not counted as a discovery.

Any failed criterion invalidates the affected run pending diagnosis. Passing all criteria establishes exact characterization only for these selected, retrospective decision-changing windows and the declared evaluator.

## Interpretation limits

The corpus reuses one hand-authored policy and familiar local-lab streams; selection conditions on a decision change. The output is a multi-class AXp over an induced Boolean evaluator, and the pilot already establishes that generic minimal-sufficiency machinery can represent this object. This extension can characterize the finite cohort and the behavior of the paired formulation. It cannot establish novelty, generalization, real-world update frequency, analyst utility, or superiority to semantic policy-differencing methods.

## Output location

Use only `results/revision/policy_evolution_differential_full_v1/`. Preserve the earlier three-case pilot unchanged. Record source, verifier, and input hashes in a protocol manifest.
