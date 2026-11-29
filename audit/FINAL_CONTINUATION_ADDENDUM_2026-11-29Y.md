# LID-DS output-path safeguard — 29 November 2026

Review of the multi-scenario CLI found that its historical default output directory could be reused accidentally for another scenario. The evaluator now requires an explicit `--output` for every non-default scenario, protecting the frozen CVE-2020-23839 artifacts. The default manifest continues to resolve to its established output directory.

Three synthetic LID-DS tests pass, including the new output-path safeguard. The complete local test suite passes, and the frozen publication manifest verifies 74/74 entries with no mismatches. These checks use test fixtures and do not represent a run on another LID-DS scenario. Remote CI for this additional change is pending. G8 remains NOT VERIFIED; overall decision remains **NO-GO**.
