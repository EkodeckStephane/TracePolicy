# Continuation addendum Q — 29 November 2026

## Companion implementation cross-check

The published Gössler et al. article links to the authors' `ddexplain` repository. Its README identifies the project as the implementation of the published paper's algorithms and labels it the final version. The public `main` reference resolved to `7153c85c0a2e568c7ec2a36d93776465f6a04fe4`. Four source files were retrieved from that pinned repository state and SHA-256 checked locally:

| File | SHA-256 |
|---|---|
| `src/ChoiceExplanation.cc` | `A3C894CB3F33D6D0983B0169575A09E5864170F8FAB5EC991F06452D3D35828B` |
| `src/Semantics.cc` | `2B1CEF60B372154EC807AEFAE7328A3D2D4125D03DDDBACB232934A1886DE5DA` |
| `src/ChoiceExplanation.hh` | `A10A8ABD3A30FAF47E01E3120006969F7EE6605C44E3132CCBC6A67A304948D7` |
| `src/TraceExplanation.cc` | `6D53891A81C3A42F028EECCF608C32AFC16B8469A06397EC0BAA8D3558264D9F` |

The implementation organizes explanation construction around model transitions, control-effective choices, controllable/uncontrollable choice levels, strict partial orders, and a generated transition-system semantics for explained traces. The inspected API exposes no explicit policy-rule deletion coordinate. This corroborates the difference between the implementation's model-transition explanation object and TracePolicy's event-position/rule-retention classifier. The finding is limited to this implementation interface; it does not show that rules cannot be encoded inside a DES model and does not establish whether the published theory subsumes TracePolicy. The code is supplementary implementation evidence, not a substitute for the version-of-record definitions and proofs.

The peer-reviewed article remains the only cited source. Its indexed publisher page and the code provide a more specific prior-art boundary, but no theorem-level separation or added scientific value is established. G1/G4 remain **NOT VERIFIED**.

## Phase 0: reference state

At drafting, the designated remote branch head was `4f6a6c1dde7c99aa347d4207b53e8133dd9cc890`; GitHub Actions run `46243882109` completed successfully on that SHA. Local mapping updates were still pending a subsequent remote commit and CI result.

## Sources

- [Published version of record, DOI 10.1016/j.artint.2026.104588](https://doi.org/10.1016/j.artint.2026.104588)
- [ScienceDirect version-of-record page](https://www.sciencedirect.com/science/article/pii/S0004370226001141)
- [Authors' final-version implementation repository](https://gitlab.laas.fr/ypencole/ddexplain)
- [Pinned repository commit `7153c85`](https://gitlab.laas.fr/ypencole/ddexplain/-/commit/7153c85c0a2e568c7ec2a36d93776465f6a04fe4)

