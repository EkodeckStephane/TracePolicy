"""Record the bounded Sigma replay evidence in the scientific gate register."""

from __future__ import annotations

import json
from pathlib import Path


gate_path = Path(__file__).with_name("FINAL_SCIENTIFIC_GATE_STATUS.json")
data = json.loads(gate_path.read_text(encoding="utf-8"))
gates = data["gates"]
screen = "audit/EXTERNAL_POLICY_BENCHMARK_CANDIDATE_SCREEN_2026-11-28.md"
replay = "audit/SIGMA_PINNED_REPLAY_2026-11-28.json"
addendum = "audit/FINAL_CONTINUATION_ADDENDUM_2026-11-28K.md"

for gate_name in ("G8", "G9"):
    evidence = gates[gate_name]["evidence"]
    for item in (screen, replay, addendum):
        if item not in evidence:
            evidence.append(item)

gates["G8"]["reason"] = (
    "No untouched independent confirmatory holdout for the claimed scope is established. "
    "Four Sigma rule-linked positive regression samples were replayed under pre-change and "
    "current rules; all eight runs matched, so they verify preservation of attached positives "
    "only. Sample terms remain unverified for redistribution, and these cases do not establish "
    "independent generalization. Wazuh/Attack Data screening found no compatible pre-existing "
    "trace for the versioned rule changes examined."
)
gates["G9"]["reason"] = (
    "The pinned Sigma replay produced one match under both rule versions for each of four "
    "positive rule-linked samples; no old/new decision change was observed. This is a narrow "
    "regression check, not evidence of differential explanation value. Margrave has direct "
    "pair-valued change-impact output and AXp theory covers minimal sufficient sets; no fair "
    "comparison, independent generalization, or task utility is established."
)
for item in (replay, addendum):
    if item not in gates["G14"]["evidence"]:
        gates["G14"]["evidence"].append(item)
gates["G14"]["reason"] = (
    "The restricted-family composability result, the absence of advantage in the Docker union "
    "sample, and the Sigma replay with no old/new decision changes are recorded. A complete "
    "negative-results register still requires audit."
)

data["decision"] = "NO-GO"
data["unconditional_scientific_go"] = False
data["submission_ready"] = False
data["latest_addendum"] = addendum
data["repository"]["audit_commit"] = "606828283af0d09da0c567ddfb6fdbc5c0e5e90b"
data["repository"]["audit_ci_run"] = "46185146933"
data["repository"]["audit_ci_conclusion"] = "success"
gate_path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
json.loads(gate_path.read_text(encoding="utf-8"))
print("Updated G8/G9/G14 evidence; all remain NOT VERIFIED; decision remains NO-GO.")
