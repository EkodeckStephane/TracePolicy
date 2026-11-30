# Continuation addendum — strict certificate schema

The explanation JSON loader no longer silently coerces malformed fields. It now rejects fractional witness values, boolean or negative integer metadata, string-valued event positions, duplicate positions/rule IDs, malformed assignments, and non-string fingerprints before constructing an `Explanation`.

Verification after this hardening: 26 focused explanation tests passed; the full suite passed (75); all 75 active manifest checks passed. The prior manifest is retained as `provenance/FROZEN_PUBLICATION_SHA256_PRE_STRICT_CERTIFICATE_SCHEMA_2026-11-30.txt`. The validator commit `d5b66500df29e08231e6e6bdaf5e0eccb53bbbc2` is undergoing GitHub Actions; this stricter-schema change is still local and awaits its own exact-commit CI.

These checks reduce serialization ambiguity; they do not establish all theorems or novelty. G2 remains **NOT VERIFIED** and the decision remains **NO-GO**.
