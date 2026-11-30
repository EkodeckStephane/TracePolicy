"""Separate exhaustive reconstruction/verification for the corrected cohort."""
from __future__ import annotations

import csv
import hashlib
import itertools
import json
import statistics
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "experiments")]
import trace_policy_engine as tpe
from local_lab_adapter import lab_policy, load_gateway_events
from revision_policy_evolution import updated_policy

OUT = ROOT / "results" / "revision" / "policy_evolution_differential_full_v2"
RESULT_PATH = OUT / "paired_explanations.json"
OPERATIONS = ("tighten_bruteforce_threshold", "relax_bruteforce_threshold",
              "remove_admin_deny_rule")
EXPECTED_COUNTS = dict(zip(OPERATIONS, (604, 693, 179)))
HORIZON = 5


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def recover_cases():
    base = lab_policy()
    variants = {op: updated_policy(base, op)[0] for op in OPERATIONS}
    records = {op: [] for op in OPERATIONS}
    hashes = {}
    for truth_file in sorted((ROOT / "local_lab/results").glob("truth_*.csv")):
        seed = int(truth_file.stem.rsplit("_", 1)[1])
        event_file = truth_file.parent / f"access_{seed}.jsonl"
        if not event_file.exists():
            raise AssertionError(f"missing input file {event_file}")
        hashes[truth_file.name] = digest(truth_file)
        hashes[event_file.name] = digest(event_file)
        with truth_file.open(newline="", encoding="utf-8") as stream:
            labels = {r["sid"]: {"label": int(r["label"]),
                                  "scenario": r["scenario"]}
                      for r in csv.DictReader(stream)}
        events = load_gateway_events(event_file, labels)
        for index, event in enumerate(events):
            trace = tuple(events[max(0, index - HORIZON + 1):index + 1])
            old = tpe.reference_eval(trace, base).alert_class
            for op in OPERATIONS:
                new = tpe.reference_eval(trace, variants[op]).alert_class
                if old != new:
                    records[op].append((seed, index, event.eid, trace, (old, new)))
    if {op: len(records[op]) for op in OPERATIONS} != EXPECTED_COUNTS:
        raise AssertionError("operation-window counts differ from frozen counts")
    return base, variants, records, hashes


def truth_table(trace, old_policy, new_policy):
    table = {}
    width = len(trace) + 1
    for mask in range(1 << width):
        assignment = tuple((mask >> bit) & 1 for bit in range(width))
        altered = tuple(event if assignment[pos]
                        else tpe.Event.stutter_like(event)
                        for pos, event in enumerate(trace))
        right_policy = new_policy if assignment[-1] else old_policy
        table[assignment] = (
            tpe.reference_eval(altered, old_policy).alert_class,
            tpe.reference_eval(altered, right_policy).alert_class,
        )
    return table


def complete_minimal_family(table, target, width):
    family = []
    for mask in range(1 << width):
        candidate = frozenset(pos for pos in range(width)
                              if mask & (1 << pos))
        if any(core <= candidate for core in family):
            continue
        if all(outcome == target for assignment, outcome in table.items()
               if all(assignment[pos] == 1 for pos in candidate)):
            family.append(candidate)
    return family


def derive_summary(rows):
    by_operation = {}
    pooled = []
    for op in OPERATIONS:
        op_rows = [row for row in rows if row["operation"] == op]
        certificates = [cert for row in op_rows
                        for cert in row["minimal_paired_explanation_family"]]
        event_counts = [sum(unit.startswith("e:") for unit in cert["core"])
                        for cert in certificates]
        sizes = [cert["size"] for cert in certificates]
        current = [row["current_event_unit"] in cert["core"]
                   for row in op_rows for cert in row["minimal_paired_explanation_family"]]
        edit = [row["edit_unit"] in cert["core"]
                for row in op_rows for cert in row["minimal_paired_explanation_family"]]
        alternatives = [len(row["minimal_paired_explanation_family"])
                        for row in op_rows]
        by_operation[op] = {
            "operation_window_pairs": len(op_rows),
            "actual_window_length_distribution": dict(sorted(Counter(
                str(row["window_length"]) for row in op_rows).items())),
            "assignment_count_distribution": dict(sorted(Counter(
                str(row["intervention_assignments"]) for row in op_rows).items())),
            "total_minimal_certificates": len(certificates),
            "alternatives_per_pair": {"min": min(alternatives),
                                       "median": statistics.median(alternatives),
                                       "max": max(alternatives)},
            "certificate_cardinality": {"min": min(sizes),
                                        "median": statistics.median(sizes),
                                        "max": max(sizes)},
            "retained_event_positions": {"min": min(event_counts),
                                         "median": statistics.median(event_counts),
                                         "max": max(event_counts)},
            "fraction_retaining_current_event": sum(current) / len(current),
            "fraction_retaining_edit_coordinate": sum(edit) / len(edit),
            "fraction_using_strict_event_subset": sum(
                count < row["window_length"]
                for row in op_rows
                for cert in row["minimal_paired_explanation_family"]
                for count in [sum(unit.startswith("e:") for unit in cert["core"])])
                / len(certificates),
        }
        pooled.extend((row, cert) for row in op_rows
                      for cert in row["minimal_paired_explanation_family"])
    return {
        "operation_window_pairs": len(rows),
        "known_operation_window_counts_match": {
            op: by_operation[op]["operation_window_pairs"] == EXPECTED_COUNTS[op]
            for op in OPERATIONS
        },
        "target": "factual ordered pair (old-policy decision, updated-policy decision)",
        "by_operation": by_operation,
        "pooled": {
            "total_minimal_certificates": len(pooled),
            "actual_window_length_distribution": dict(sorted(Counter(
                str(row["window_length"]) for row, _ in pooled).items())),
            "assignment_count_distribution": dict(sorted(Counter(
                str(row["intervention_assignments"]) for row, _ in pooled).items())),
            "certificate_cardinality": {
                "min": min(cert["size"] for _, cert in pooled),
                "median": statistics.median(cert["size"] for _, cert in pooled),
                "max": max(cert["size"] for _, cert in pooled),
            },
            "fraction_retaining_current_event": sum(
                row["current_event_unit"] in cert["core"]
                for row, cert in pooled) / len(pooled),
            "fraction_retaining_edit_coordinate": sum(
                row["edit_unit"] in cert["core"] for row, cert in pooled) / len(pooled),
            "fraction_using_strict_event_subset": sum(
                sum(unit.startswith("e:") for unit in cert["core"])
                < row["window_length"] for row, cert in pooled) / len(pooled),
        },
        "interpretation_scope": (
            "exact characterization of selected changed-decision operation-window "
            "pairs in one retrospective corpus; generic AXp representation; "
            "no external-generalization or novelty claim"),
    }


def main():
    rows = json.loads(RESULT_PATH.read_text(encoding="utf-8"))
    base, variants, cases, input_hashes = recover_cases()
    expected = [(op, i, case) for op in OPERATIONS
                for i, case in enumerate(cases[op])]
    if len(rows) != len(expected):
        raise AssertionError("operation-window row count mismatch")
    checked_certificates = 0
    checked_witnesses = 0
    for row, (op, case_index, case) in zip(rows, expected):
        seed, index, event_id, trace, target = case
        change = updated_policy(base, op)[1][0]
        edit_unit = f"d:{change['rule_id']}.{change['field']}"
        if (row["operation"], row["candidate_index"], row["seed"],
                row["event_index"], row["event_id"], row["window_length"],
                row["current_event_unit"], row["edit_unit"],
                tuple(row["target_ordered_alert_pair"])) != (
                op, case_index, seed, index, event_id, len(trace),
                f"e:{len(trace)-1}", edit_unit, target):
            raise AssertionError(f"case identity/target mismatch at {op}/{case_index}")
        table = truth_table(trace, base, variants[op])
        units = [f"e:{i}" for i in range(len(trace))] + [edit_unit]
        if row["units"] != units or row["intervention_assignments"] != 2 ** len(units):
            raise AssertionError(f"domain-width mismatch at {op}/{case_index}")
        if table[(1,) * len(units)] != target:
            raise AssertionError("factual pair mismatch")
        expected_family = complete_minimal_family(table, target, len(units))
        indices = {name: pos for pos, name in enumerate(units)}
        actual_family = []
        for cert in row["minimal_paired_explanation_family"]:
            core = frozenset(indices[name] for name in cert["core"])
            actual_family.append(core)
            if cert["size"] != len(core) or edit_unit not in cert["core"]:
                raise AssertionError("certificate size/edit invariant mismatch")
            if not all(value == target for assignment, value in table.items()
                       if all(assignment[pos] == 1 for pos in core)):
                raise AssertionError("insufficient certificate")
            if set(cert["deletion_witnesses"]) != set(cert["core"]):
                raise AssertionError("incomplete deletion witness coverage")
            for unit, record in cert["deletion_witnesses"].items():
                bits = record["retained_assignment"]
                assignment = tuple(int(bits[name]) for name in units)
                if not all(assignment[pos] == 1 for pos in core - {indices[unit]}):
                    raise AssertionError("witness fails remaining-core condition")
                if table[assignment] == target or list(table[assignment]) != record["resulting_pair"]:
                    raise AssertionError("invalid deletion counterexample")
                checked_witnesses += 1
            checked_certificates += 1
        canon = lambda family: sorted(tuple(sorted(x)) for x in family)
        if canon(actual_family) != canon(expected_family):
            raise AssertionError(f"complete minimal family mismatch at {op}/{case_index}")

    summary_path = OUT / "summary.json"
    stored_summary = json.loads(summary_path.read_text(encoding="utf-8"))
    derived_summary = derive_summary(rows)
    if stored_summary != derived_summary:
        raise AssertionError("stored aggregate summary differs from case-level recomputation")
    manifest_path = OUT / "protocol_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_hashes = {
        "input_sha256": input_hashes,
        "protocol_sha256": digest(ROOT / "audit/PAIRED_DIFFERENTIAL_FULL_COHORT_PROTOCOL_V2_2026-11-30.md"),
        "runner_sha256": digest(ROOT / "experiments/revision_policy_differential_full_cohort_v2.py"),
        "core_engine_sha256": digest(ROOT / "experiments/revision_policy_differential_full_cohort.py"),
        "verifier_sha256": digest(Path(__file__)),
        "update_source_sha256": digest(ROOT / "experiments/revision_policy_evolution.py"),
        "output_sha256": {"paired_explanations.json": digest(RESULT_PATH),
                          "summary.json": digest(summary_path)},
    }
    for key, expected_value in expected_hashes.items():
        if manifest[key] != expected_value:
            raise AssertionError(f"manifest {key} mismatch")
    if manifest["analysis_status"] != (
        "post hoc exploratory correction after inspection of invalidated v1 outputs; not confirmatory"):
        raise AssertionError("analysis status is mislabeled")
    result = {
        "operation_window_pairs_verified": len(rows),
        "window_lengths_verified": {"1_to_5": True},
        "assignment_counts_verified": True,
        "expected_operation_window_counts": EXPECTED_COUNTS,
        "case_level_aggregates_recomputed": True,
        "complete_minimal_families_match_independent_exhaustive_enumeration": True,
        "edit_coordinate_invariant_holds_for_all_certificates": True,
        "certificates_checked": checked_certificates,
        "deletion_witnesses_checked": checked_witnesses,
        "input_and_source_hashes_match_manifest": True,
        "verification_scope": "same reference evaluator and update constructor; separate corpus scan, bit-mask enumeration, complete-family enumeration, witness validation, and summary aggregation",
    }
    verification_path = OUT / "independent_verification.json"
    verification_path.write_text(json.dumps(result, indent=2) + "\n",
                                 encoding="utf-8", newline="\n")
    manifest["independent_verification_sha256"] = digest(verification_path)
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8", newline="\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
