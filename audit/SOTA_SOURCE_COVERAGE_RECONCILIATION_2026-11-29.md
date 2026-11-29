# SOTA source-coverage reconciliation — 29 November 2026

## Count from the current comparison matrix

`SOTA_COMPARISON_MATRIX.csv` parses as 21 data rows, with all 11 fields populated for every row. Classification from the row-level status field gives:

| Source status in current matrix | Count | Treatment |
|---|---:|---|
| Full text reviewed, including the published OASIcs DX 2024 paper | 19 | Source-by-source comparison remains incomplete for several entries, as each row states |
| Peer-reviewed 2026 journal article assessed through publisher preview | 1 | Publication status verified; theorem-level comparison remains open |
| DX'19 author-hosted workshop contribution, institutional record says “Conferences without Proceedings” | 1 | Internal prior-art lead; excluded from the manuscript bibliography |
| **Matrix total** | **21** | — |

The SOTA review also retains one unreviewed public preprint as an internal discovery lead outside this matrix. It is excluded from all submitted materials. The 21-row matrix plus this lead gives 22 tracked source items in these two registers.

## Stale aggregate corrected

An earlier gate reason reported 21 sources as 18 peer-reviewed full texts, one preprint lead, and two publisher-preview sources. That aggregate does not reconcile to the current matrix: the current matrix contains 21 rows, including the added 2024 OASIcs article and DX'19 workshop lead, and only one publisher-preview row. The old aggregate is withdrawn. The row-level status field and this reconciliation are now authoritative for current coverage. The project must still verify peer-review status per individual publication record and complete source-to-claim collision analysis before G5 can pass.

## Bibliography constraint

The submitted manuscript bibliography cites the 2026 journal article for this discrete-event explanation lineage; it does not cite the DX'19 non-proceedings workshop paper or the unreviewed temporal preprint lead. The Lamperti–Zanella paper is an archival OASIcs proceedings publication with DOI and full publisher text; whether to cite it in the final manuscript depends on the final scope of the related-work discussion, not on a need to represent it as an IDS explanation baseline.

## Phase decision

G5 remains **NOT VERIFIED**. A reconciled source count is bookkeeping evidence, not proof that the literature search is exhaustive or that the original contribution has been established. G1 also remains **NOT VERIFIED**.

