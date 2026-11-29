# LID-DS multi-scenario follow-up screen

**Screen date:** 2026-11-29  
**Decision:** a cross-scenario evaluation is feasible from the official LID-DS 2021 share, but no additional scenario has yet been acquired or evaluated.

## Current evidence and gap

The existing experiment uses only `CVE-2020-23839` from LID-DS 2021. Its 880-recording test set validates recording-level alert behavior within that one scenario; it does not validate transfer to another application or vulnerability. The archive already in the project cannot support a cross-scenario claim.

The LID-DS 2021 repository links to a public Proton Drive folder. Inspection of that share on 2026-11-29 showed 15 separately selectable scenario ZIP files. The published dataset report also enumerates 15 LID-DS 2021 scenarios and reports per-scenario syscall volumes. The share allows single-file selection, so the full dataset need not be downloaded.

The two smallest scenarios other than the already-used CVE-2020-23839 archive are:

| Scenario | Archive size | Distinct context | Acquisition status |
|---|---:|---|---|
| CVE-2014-0160 (Heartbleed) | 391.91 MB | OpenSSL / information disclosure | Available as an individual share row; not acquired |
| CVE-2012-2122 (MySQL authentication bypass) | 677.70 MB | MySQL / authentication bypass | Available as an individual share row; not acquired |

This selection is based on archive size among unused scenarios, fixed before examining any prediction or explanation result. It is a resource-bounded cross-scenario extension, not a representative sample of all 15 scenarios. A broader claim would require a stratified or complete multi-scenario evaluation.

## Reproducible acquisition and evaluation plan

1. Acquire only the two named ZIPs from the official share and preserve the original bytes, source URL, retrieval time and SHA-256. Keep raw archives outside the publication package unless redistribution terms are confirmed.
2. Audit outer ZIP and nested recording integrity; inventory scenario metadata, labels, syscall format, timestamps, process/thread identity, and each file's train/validation/test assignment before running the detector.
3. Reuse the CVE-2020-23839 policy-construction algorithm and all fixed thresholds unchanged. Fit the declared action and temporal policies only from each scenario's training-normal partition; use validation only for the already-declared selection rule. Record the resulting policy and input hashes before opening test traces or test labels.
4. Replay each scenario's test syscall streams independently, preserving each archive's native ordering and recording boundaries. Join labels only after predictions and manifests are frozen. Report alert metrics at the dataset's supported label unit; use exploit timing only when the authoritative recording metadata makes the mapping unambiguous.
5. On alerting test records, evaluate event-only, rule-only, every separated-core union, and exact joint explanations against the full declared intervention domain. Save raw outputs, alternate minimal cores, witnesses, runtime and memory. Do not treat alert labels as ground truth for explanation utility.
6. Report each scenario separately. Treat the exercise as replication of the explanation procedure across distinct LID-DS scenarios from one dataset family, not independent dataset generalization, analyst benefit, or real-world attack attribution.

## Acquisition route and limitations

- Official dataset repository and 2021 share: <https://github.com/LID-DS/LID-DS>.
- Peer-reviewed dataset report: Grimmer et al., *Dataset Report: LID-DS 2021*, DOI <https://doi.org/10.1007/978-3-031-35190-7_6>.
- Public share inspected: <https://drive.proton.me/urls/BWKRGQK994#fCK9JKL93Sjm>.
- The 2019 LID-DS download is a separate 13-GB archive hosted through the COMIDDS page; its benign activity is synthetic and it uses a single Ubuntu host. It is a less efficient first extension than the individual 2021 archives and is not selected here.
- A third-party direct link for an individual 2019 CVE-2017-7529 archive returned HTTP 404 on this screen. It is not used as an acquisition source.

## Decision

The file-level acquisition route removes the need to fetch the 15-scenario bundle. Cross-scenario evaluation remains **NOT VERIFIED** until the two selected files are acquired, integrity-checked, processed with the frozen rules above, and all outputs are examined. G8 remains NOT VERIFIED. This screen does not upgrade the external-validation gate or change the overall NO-GO decision.

