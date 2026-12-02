"""Check strict public event, policy-time, and retention-horizon validation."""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import trace_policy_engine as tpe


def must_reject(label, call, exception, message):
    try:
        call()
    except exception as exc:
        if message not in str(exc):
            raise AssertionError(f"{label}: wrong error message: {exc}") from exc
        return {"case": label, "rejected": True, "exception": type(exc).__name__}
    raise AssertionError(f"{label}: malformed input was accepted")


def main():
    outcomes = []
    for label, value in (("nan", float("nan")), ("positive_infinity", float("inf")),
                         ("negative_infinity", float("-inf"))):
        outcomes.append(must_reject(
            f"event_timestamp_{label}",
            lambda value=value: tpe.Event("bad-time", value, "read", "file", "user"),
            ValueError, "timestamp must be finite"))

    outcomes.append(must_reject(
        "boolean_malicious_label",
        lambda: tpe.Event("bad-label", 0, "read", "file", "user", malicious=True),
        TypeError, "malicious label must be an integer"))

    for label, value in (("nan", float("nan")), ("positive_infinity", float("inf")),
                         ("negative_infinity", float("-inf"))):
        outcomes.append(must_reject(
            f"policy_created_at_{label}",
            lambda value=value: tpe.PolicyVersion("bad-time", 1, (), created_at=value),
            ValueError, "creation time must be finite"))

    policy = tpe.PolicyVersion("retention", 1, ())
    for label, value in (("boolean", True), ("fractional", 1.5), ("string", "4")):
        outcomes.append(must_reject(
            f"retention_horizon_{label}",
            lambda value=value: tpe.IncrementalEvaluator(policy, retention_horizon=value),
            TypeError, "retention_horizon must be a nonnegative integer"))
    for value in (-1, -4):
        outcomes.append(must_reject(
            f"retention_horizon_negative_{value}",
            lambda value=value: tpe.IncrementalEvaluator(policy, retention_horizon=value),
            ValueError, "retention_horizon must be nonnegative"))

    temporal = tpe.PolicyVersion("temporal", 1, (
        tpe.Rule("D", 1, tpe.DENY, tpe.Selector(),
                 tpe.Guard(seq_actions=("read", "connect"), seq_horizon=3)),
    ))
    required = tpe.policy_monitor_horizon(temporal)
    zero = tpe.IncrementalEvaluator(temporal, retention_horizon=0).retention_horizon
    larger = tpe.IncrementalEvaluator(temporal, retention_horizon=5).retention_horizon
    if required != 3 or zero != required or larger != 5:
        raise AssertionError("valid retention values do not preserve the required/requested history")
    outcomes.extend((
        {"case": "zero_uses_required_monitor_horizon", "accepted": True, "actual": zero},
        {"case": "larger_integer_is_preserved", "accepted": True, "actual": larger},
    ))

    result = {
        "date": "2026-12-02",
        "cases_checked": len(outcomes),
        "malformed_inputs_rejected": sum(item.get("rejected", False) for item in outcomes),
        "valid_retention_cases_preserved": sum(item.get("accepted", False) for item in outcomes),
        "outcomes": outcomes,
        "scope": "Event timestamps and labels, PolicyVersion creation time, and IncrementalEvaluator retention_horizon only",
        "scientific_gate_effect": "bounded G2 input-validation evidence; does not close G2 or alter scientific claims",
    }
    output = ROOT / "audit/G2_INPUT_SCHEMA_AUDIT_2026-12-02.json"
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8", newline="\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
