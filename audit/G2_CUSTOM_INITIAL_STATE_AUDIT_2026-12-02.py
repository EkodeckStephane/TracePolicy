"""Finite differential audit for nonempty initial states and streaming replay.

This is bounded implementation evidence, not a proof over every SystemState.
Run from the repository root with ``python audit/G2_CUSTOM_INITIAL_STATE_AUDIT_2026-12-02.py``.
"""
from __future__ import annotations

from itertools import product
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import trace_policy_engine as tpe


def make_policies():
    wildcard = tpe.Selector()
    read = tpe.Selector(action="read")
    return (
        tpe.PolicyVersion("custom-state-0", 0, (
            tpe.Rule("deny-all", 1, tpe.DENY, wildcard),
            tpe.Rule("allow-trusted", 2, tpe.ALLOW, wildcard,
                     tpe.Guard(state_comparisons=(("trusted", "==", True),))),
        )),
        tpe.PolicyVersion("custom-state-1", 0, (
            tpe.Rule("deny-after-two", 2, tpe.DENY, wildcard,
                     tpe.Guard(state_comparisons=(("event_count", ">=", 2),))),
            tpe.Rule("allow-read", 1, tpe.ALLOW, read),
        )),
        tpe.PolicyVersion("custom-state-2", 0, (
            tpe.Rule("allow-two-reads", 2, tpe.ALLOW, wildcard,
                     tpe.Guard(state_comparisons=(("action_count:read", ">=", 2),))),
            tpe.Rule("deny-write", 1, tpe.DENY, tpe.Selector(action="write"),
                     tpe.Guard(seq_actions=("read", "write"), seq_horizon=2)),
        )),
        tpe.PolicyVersion("custom-state-3", 0, (
            tpe.Rule("allow-safe", 2, tpe.ALLOW, wildcard,
                     tpe.Guard(state_comparisons=(("mode", "==", "safe"),))),
            tpe.Rule("deny-write", 3, tpe.DENY, tpe.Selector(action="write")),
            tpe.Rule("deny-read", 1, tpe.DENY, read),
        )),
    )


def main():
    initials = [
        tpe.SystemState({"event_count": count, "trusted": trusted, "mode": mode})
        for count, trusted, mode in product(range(3), (False, True), ("safe", "restricted"))
    ]
    traces = [
        [tpe.Event(f"e{i}", float(i), action, "resource", "subject")
         for i, action in enumerate(actions)]
        for size in range(1, 5)
        for actions in product(("read", "write"), repeat=size)
    ]
    policy_count = initial_count = trace_count = prefix_checks = index_checks = 0
    mismatch_examples = []

    for policy in make_policies():
        policy_count += 1
        index = tpe.StaticIndex(policy)
        for initial in initials:
            initial_count += 1
            for trace in traces:
                trace_count += 1
                inc = tpe.IncrementalEvaluator(
                    policy, initial_state=initial, retention_horizon=2
                )
                for end in range(1, len(trace) + 1):
                    prefix = trace[:end]
                    expected = tpe.reference_eval(
                        prefix, policy, state=tpe.derive_state(prefix, initial)
                    )
                    indexed = index.eval(
                        prefix, state=tpe.derive_state(prefix, initial)
                    )
                    index_checks += 1
                    if (expected.alert_class, expected.decision, expected.top) != (
                        indexed.alert_class, indexed.decision, indexed.top
                    ):
                        mismatch_examples.append({"kind": "reference-vs-index", "pid": policy.pid,
                                                  "end": end, "expected": expected.__dict__,
                                                  "actual": indexed.__dict__})

                    streamed = inc.push(prefix[-1])
                    prefix_checks += 1
                    if (expected.alert_class, expected.decision, expected.top) != (
                        streamed.alert_class, streamed.decision, streamed.top
                    ):
                        mismatch_examples.append({"kind": "reference-vs-incremental", "pid": policy.pid,
                                                  "end": end, "expected": expected.__dict__,
                                                  "actual": streamed.__dict__})
                    retained = index.eval(inc.trace, state=inc.state)
                    if (streamed.alert_class, streamed.decision, streamed.top) != (
                        retained.alert_class, retained.decision, retained.top
                    ):
                        mismatch_examples.append({"kind": "incremental-retained-replay", "pid": policy.pid,
                                                  "end": end, "streamed": streamed.__dict__,
                                                  "retained": retained.__dict__})

    result = {
        "scope": "4 policies x 12 nonempty initial states x 30 traces; compare reference, static index, and incremental replay at each prefix",
        "policies": policy_count,
        "initial_states": initial_count,
        "traces": trace_count,
        "reference_index_prefix_comparisons": index_checks,
        "reference_incremental_prefix_comparisons": prefix_checks,
        "mismatches": len(mismatch_examples),
        "mismatch_examples": mismatch_examples[:10],
        "retention_horizon": 2,
        "states_include": ["nonzero event_count", "trusted flag", "mode"],
        "limitation": "finite hand-constructed policies, Boolean action traces up to length 4, and 12 initial states; no claim about all supported values or all policy semantics",
    }
    out = ROOT / "audit/G2_CUSTOM_INITIAL_STATE_AUDIT_2026-12-02.json"
    out.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(result, indent=2))
    if mismatch_examples:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
