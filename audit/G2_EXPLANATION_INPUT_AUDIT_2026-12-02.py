"""Check validation of the public explanation-domain and explainer controls."""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import trace_policy_engine as tpe


def expect(label, call, exception, message):
    try:
        call()
    except exception as exc:
        if message not in str(exc):
            raise AssertionError(f"{label}: unexpected error: {exc}") from exc
        return {"case": label, "rejected": True, "exception": type(exc).__name__}
    raise AssertionError(f"{label}: malformed input was accepted")


def main():
    trace = [tpe.Event("e0", 0, "read", "file", "user"),
             tpe.Event("e1", 1, "write", "file", "user")]
    policy = tpe.PolicyVersion("input-audit", 1,
                               (tpe.Rule("D", 1, tpe.DENY, tpe.Selector()),))
    outcomes = []
    for label, value in (("boolean", True), ("fractional", 1.5), ("string", "2")):
        outcomes.append(expect(
            f"horizon_{label}", lambda value=value: tpe.explanation_unit_info(trace, policy, value),
            TypeError, "horizon must be a positive integer"))
    for value in (0, -1):
        outcomes.append(expect(
            f"horizon_nonpositive_{value}",
            lambda value=value: tpe.explanation_unit_info(trace, policy, value),
            ValueError, "positive horizon required"))
    for label, value in (("one", 1), ("zero", 0), ("none", None), ("text", "false")):
        outcomes.append(expect(
            f"relevant_only_{label}",
            lambda value=value: tpe.explanation_unit_info(trace, policy, relevant_only=value),
            TypeError, "relevant_only must be a boolean"))
    for label, value in (("none", None), ("text", "event"), ("bad_member", [None])):
        outcomes.append(expect(
            f"trace_{label}", lambda value=value: tpe.explanation_unit_info(value, policy),
            TypeError, "trace must"))
    outcomes.append(expect(
        "policy_wrong_type", lambda: tpe.explanation_unit_info(trace, None),
        TypeError, "policy must be a PolicyVersion"))

    for label, value in (("boolean", True), ("fractional", 1.5), ("string", "18")):
        outcomes.append(expect(
            f"max_units_{label}",
            lambda value=value: tpe.min_explain_bruteforce(trace, policy, max_units=value),
            TypeError, "max_units must be a positive integer"))
    for value in (0, -1):
        outcomes.append(expect(
            f"max_units_nonpositive_{value}",
            lambda value=value: tpe.exact_sufficiency_of_selected(trace, policy, set(), max_units=value),
            ValueError, "max_units must be positive"))
    outcomes.append(expect(
        "selected_units_not_a_set",
        lambda: tpe.exact_sufficiency_of_selected(trace, policy, ["r:D"]),
        TypeError, "selected_units must be a set"))

    eps, rids, units = tpe.explanation_unit_info(trace, policy, horizon=1, relevant_only=False)
    if eps != [1] or rids != ["D"] or units != ["e:1", "r:D"]:
        raise AssertionError("valid public explanation controls changed their declared domain")
    outcomes.append({"case": "valid_controls_preserved", "accepted": True})

    result = {
        "date": "2026-12-02",
        "cases_checked": len(outcomes),
        "malformed_inputs_rejected": sum(item.get("rejected", False) for item in outcomes),
        "valid_cases_preserved": sum(item.get("accepted", False) for item in outcomes),
        "outcomes": outcomes,
        "scope": "explanation_unit_info, min_explain_bruteforce, and exact_sufficiency_of_selected public controls",
        "scientific_gate_effect": "bounded G2 API validation evidence; G2 remains open",
    }
    output = ROOT / "audit/G2_EXPLANATION_INPUT_AUDIT_2026-12-02.json"
    output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n",
                      encoding="utf-8", newline="\n")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
