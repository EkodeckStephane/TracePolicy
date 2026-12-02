"""Check policy CSV loss prevention and supported-policy round trips."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import pandas as pd
import policy_io
import trace_policy_engine as tpe


def main():
    sequential = tpe.PolicyVersion("loss-demo", 1, (
        tpe.Rule("seq-deny", 1, tpe.DENY, tpe.Selector("connect"),
                 tpe.Guard(seq_actions=("read", "connect"), seq_horizon=2)),
    ))
    trace = [tpe.Event("connect", 0.0, "connect", "resource", "user")]
    original_class = tpe.reference_eval(trace, sequential).alert_class
    legacy_payload = [{
        "pid": sequential.pid, "version": sequential.version, "rid": "seq-deny",
        "priority": 1, "effect": tpe.DENY, "action": "connect",
        "resource_class": "*", "subject_class": "*", "fallback_nonstutter": 0,
    }]
    supported_columns = (
        "pid", "version", "rid", "priority", "effect", "action",
        "resource_class", "subject_class", "fallback_nonstutter",
    )
    supported = tpe.PolicyVersion("darpa-smoke", 1, (
        tpe.Rule("allow-read", 10, tpe.ALLOW, tpe.Selector("read")),
        tpe.Rule("D_DARPA_UNSEEN_SELECTOR", 0, tpe.DENY, tpe.Selector(),
                 tpe.Guard(comparisons=(("action", "!=", "__STUTTER__"),))),
    ))
    with tempfile.TemporaryDirectory(prefix="tracepolicy_csv_audit_") as temp:
        root = Path(temp)
        legacy_path = root / "legacy.csv"
        pd.DataFrame(legacy_payload, columns=supported_columns).to_csv(legacy_path, index=False)
        legacy_loaded = policy_io.load_policy_csv(legacy_path)
        legacy_class = tpe.reference_eval(trace, legacy_loaded).alert_class

        rejected = False
        try:
            policy_io.save_policy_csv(sequential, root / "must_not_be_written.csv")
        except ValueError as exc:
            rejected = "cannot represent guard" in str(exc)

        current_path = root / "supported.csv"
        policy_io.save_policy_csv(supported, current_path)
        current_loaded = policy_io.load_policy_csv(current_path)

    historical_path = ROOT / "results/raw/rq5_darpa_policy_rules.csv"
    historical = policy_io.load_policy_csv(historical_path)
    fallback = historical.rules[-1]
    result = {
        "legacy_loss_demo": {
            "original_class": original_class,
            "legacy_csv_reloaded_class": legacy_class,
            "decision_changed": original_class != legacy_class,
        },
        "new_save_rejects_unrepresentable_guard": rejected,
        "supported_policy_hash_roundtrip": (
            tpe.policy_content_sha256(supported) == tpe.policy_content_sha256(current_loaded)
        ),
        "historical_darpa_artifact": {
            "path": "results/raw/rq5_darpa_policy_rules.csv",
            "rule_count": len(historical.rules),
            "policy_id": historical.pid,
            "version": historical.version,
            "fallback_rid": fallback.rid,
            "fallback_guard_preserved": fallback.guard == tpe.Guard(
                comparisons=(("action", "!=", "__STUTTER__"),)
            ),
        },
        "scope": "guard forms supported by the CSV adapter, malformed/inconsistent metadata tests, and one archived DARPA policy; no claim that every external CSV is trustworthy",
    }
    out = ROOT / "audit/G2_POLICY_CSV_ROUNDTRIP_AUDIT_2026-12-02.json"
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(result, indent=2))
    if (not result["legacy_loss_demo"]["decision_changed"]
            or not rejected or not result["supported_policy_hash_roundtrip"]
            or len(historical.rules) != 79 or not result["historical_darpa_artifact"]["fallback_guard_preserved"]):
        raise SystemExit(2)


if __name__ == "__main__":
    main()
