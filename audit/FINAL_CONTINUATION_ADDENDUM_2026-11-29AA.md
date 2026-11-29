# LID-DS scenario source and size reconciliation — 29 November 2026

## Finding

The prior LID-DS 2021 follow-up screen records two individual archive sizes from the official Proton Drive share: 391.91 MB for CVE-2014-0160 and 677.70 MB for CVE-2012-2122. A later web search found a third-party LID-DS page giving 148 MB and 155 MB for those scenario names. These values are not interchangeable evidence for one artifact. The third-party page does not identify its table as the official 2021 share; it lists ten scenarios, whereas the official repository links to LID-DS 2019 and LID-DS 2021 separately, and the 2021 dataset report describes fifteen scenarios. Version, included modalities, and archive packaging may explain the size difference, but this was not verified from file bytes.

## Acquisition rule

Retain the previously selected 2021 Proton-share objects as the intended inputs. Do not use the smaller third-party page or a 2019 package as a substitute. Once an archive is available locally, record its share filename, source link, retrieval time, byte size, SHA-256, and internal scenario/version metadata before evaluating it. If those properties identify a different edition or structure, stop the cross-scenario protocol and revise the preregistered source record before reading test outcomes.

## Current access status

The official LID-DS repository publicly links both the 2021 and 2019 downloads. The expected `D:\dataset` archive paths are absent from this environment. No archive was downloaded, hashed, or evaluated in this increment. The file-level share listing and sizes in the earlier screen remain historical acquisition evidence and have not been independently reproduced in this session.

## Sources

- [Official LID-DS repository and distinct 2021/2019 download links](https://github.com/LID-DS/LID-DS)
- [Peer-reviewed LID-DS 2021 dataset report](https://doi.org/10.1007/978-3-031-35190-7_6)
- [Third-party page listing smaller scenario sizes, edition unspecified](https://www.exploids.de/lid-ds/)
- [Earlier acquisition screen and resource-bounded scenario choice](LIDDS_MULTISCENARIO_FOLLOWUP_SCREEN_2026-11-29.md)
