"""Reconcile the external-validation and policy-version gaps with Sigma replay evidence."""

from __future__ import annotations

import csv
from pathlib import Path


path = Path(__file__).with_name("SCIENTIFIC_GAP_REGISTER.csv")
with path.open("r", encoding="utf-8-sig", newline="") as stream:
    rows = list(csv.DictReader(stream))
    fields = list(rows[0])

for row in rows:
    if row["id"] == "GAP-05":
        row["baseline_finding"] = (
            "BETH is one-host exploratory, THEIA is a familiar engagement/derivative, and "
            "LID-DS CVE-2020-23839 has already been used; no untouched independent confirmatory "
            "holdout is established. Four Sigma rule-linked positive regression samples were "
            "replayed against pre-change and current rules; all eight runs matched, verifying "
            "preservation of attached positives only. Sample-specific telemetry terms remain "
            "unverified, and the cases do not establish independence."
        )
        row["required_action"] = (
            "Preserve DRL author attribution and verify sample-specific terms; establish an "
            "untouched independent holdout with prespecified policies and evaluation; pin the "
            "engine and validate any adapter. Keep the validation gap open until independent "
            "evidence supports the claimed scope."
        )
    elif row["id"] == "GAP-07":
        row["baseline_finding"] += (
            " A pinned EVTX replay on four Sigma rule-linked positive cases produced one match "
            "under both old and current rules for each case (eight runs); no old/new decision "
            "difference was observed. This preserves attached positives but does not show "
            "differential diagnostic value or policy-specific utility."
        )
    if row["id"] in {"GAP-05", "GAP-07"}:
        evidence = [item for item in row["evidence"].split("; ") if item]
        evidence.extend(
            [
                "audit/SIGMA_PINNED_REPLAY_2026-11-28.json",
                "audit/FINAL_CONTINUATION_ADDENDUM_2026-11-28J.md",
            ]
        )
        row["evidence"] = "; ".join(dict.fromkeys(evidence))

with path.open("w", encoding="utf-8-sig", newline="") as stream:
    writer = csv.DictWriter(stream, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
print("Updated GAP-05 and GAP-07 evidence; statuses remain open.")
