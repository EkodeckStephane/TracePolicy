"""Enumerate paired minimal explanations for every changed Docker window.

This is a descriptive, retrospective cohort extension. Selection and metrics
are frozen in audit/PAIRED_DIFFERENTIAL_FULL_COHORT_PROTOCOL_2026-11-30.md.
It makes no novelty or population-level claim.
"""
from __future__ import annotations

import csv
import hashlib
import itertools
import json
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "experiments")]
import trace_policy_engine as tpe
from local_lab_adapter import lab_policy, load_gateway_events
from revision_policy_evolution import updated_policy

LAB = ROOT / "local_lab" / "results"
OUT = ROOT / "results" / "revision" / "policy_evolution_differential_full_v1"
HORIZON = 5
EXPECTED_COUNTS = {
    "tighten_bruteforce_threshold": 604,
    "relax_bruteforce_threshold": 693,
    "remove_admin_deny_rule": 179,
}
OPERATIONS = tuple(EXPECTED_COUNTS)


def digest(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            hasher.update(block)
    return hasher.hexdigest()


def enumerate_changed_windows():
    base = lab_policy()
    variants = {op: updated_policy(base, op)[0] for op in OPERATIONS}
    cases = {op: [] for op in OPERATIONS}
    input_hashes = {}
    for truth_path in sorted(LAB.glob("truth_*.csv")):
        seed = int(truth_path.stem.rsplit("_", 1)[1])
        event_path = LAB / f"access_{seed}.jsonl"
        if not event_path.is_file():
            raise FileNotFoundError(event_path)
        input_hashes[truth_path.name] = digest(truth_path)
        input_hashes[event_path.name] = digest(event_path)
        with truth_path.open(newline="", encoding="utf-8") as stream:
            labels = {row["sid"]: {"label": int(row["label"]),
                                    "scenario": row["scenario"]}
                      for row in csv.DictReader(stream)}
        events = load_gateway_events(event_path, labels)
        for index, event in enumerate(events):
            trace = events[max(0, index - HORIZON + 1):index + 1]
            old_decision = tpe.reference_eval(trace, base).alert_class
            for operation in OPERATIONS:
                new_decision = tpe.reference_eval(
                    trace, variants[operation]).alert_class
                if old_decision != new_decision:
                    cases[operation].append({
                        "seed": seed,
                        "event_index": index,
                        "event_id": event.eid,
                        "trace": trace,
                        "target": (old_decision, new_decision),
                    })
    observed_counts = {op: len(cases[op]) for op in OPERATIONS}
    if observed_counts != EXPECTED_COUNTS:
        raise AssertionError(
            f"frozen changed-window counts differ: {observed_counts}")
    return base, variants, cases, input_hashes


def paired_truth_table(trace, base, updated, edit_unit):
    units = [f"e:{position}" for position in range(len(trace))]
    units.append(edit_unit)
    table = {}
    for assignment in itertools.product((0, 1), repeat=len(units)):
        changed_trace = [
            event if assignment[position] else tpe.Event.stutter_like(event)
            for position, event in enumerate(trace)
        ]
        branch_policy = updated if assignment[-1] else base
        table[assignment] = (
            tpe.reference_eval(changed_trace, base).alert_class,
            tpe.reference_eval(changed_trace, branch_policy).alert_class,
        )
    return units, table


def minimal_family(units, table, target):
    family = []
    for size in range(len(units) + 1):
        for positions in itertools.combinations(range(len(units)), size):
            candidate = set(positions)
            if any(core <= candidate for core in family):
                continue
            if all(value == target for assignment, value in table.items()
                   if all(assignment[i] == 1 for i in candidate)):
                family.append(candidate)
    return family


def deletion_witness(units, table, target, retained):
    for assignment, value in sorted(table.items()):
        if all(assignment[i] == 1 for i in retained) and value != target:
            return ({units[i]: assignment[i] for i in range(len(units))}, list(value))
    return None


def summarize(rows):
    by_operation = {}
    all_cores = []
    for operation in OPERATIONS:
        op_rows = [row for row in rows if row["operation"] == operation]
        cores = [core for row in op_rows
                 for core in row["minimal_paired_explanation_family"]]
        sizes = [core["size"] for core in cores]
        event_counts = [sum(unit.startswith("e:") for unit in core["core"])
                        for core in cores]
        current_retained = ["e:4" in core["core"] for core in cores]
        edit_retained = [row["edit_unit"] in core["core"]
                         for row in op_rows
                         for core in row["minimal_paired_explanation_family"]]
        by_operation[operation] = {
            "operation_window_pairs": len(op_rows),
            "total_minimal_certificates": len(cores),
            "alternative_certificate_counts": {
                "min": min(len(row["minimal_paired_explanation_family"])
                           for row in op_rows),
                "median": statistics.median(
                    len(row["minimal_paired_explanation_family"])
                    for row in op_rows),
                "max": max(len(row["minimal_paired_explanation_family"])
                           for row in op_rows),
            },
            "certificate_size": {"min": min(sizes),
                                 "median": statistics.median(sizes),
                                 "max": max(sizes)},
            "event_units_per_certificate": {"min": min(event_counts),
                                            "median": statistics.median(event_counts),
                                            "max": max(event_counts)},
            "fraction_retaining_current_event_e4": sum(current_retained) / len(current_retained),
            "fraction_retaining_edit_coordinate": sum(edit_retained) / len(edit_retained),
            "fraction_using_strict_event_subset": sum(n < HORIZON for n in event_counts) / len(event_counts),
        }
        all_cores.extend(cores)
    return {
        "operations": len(OPERATIONS),
        "operation_window_pairs": len(rows),
        "known_operation_window_counts_match": {
            op: by_operation[op]["operation_window_pairs"] == EXPECTED_COUNTS[op]
            for op in OPERATIONS
        },
        "target": "factual ordered pair (old-policy decision, updated-policy decision)",
        "intervention_assignments_per_pair": 2 ** (HORIZON + 1),
        "by_operation": by_operation,
        "pooled": {
            "total_minimal_certificates": len(all_cores),
            "certificate_size": {
                "min": min(core["size"] for core in all_cores),
                "median": statistics.median(core["size"] for core in all_cores),
                "max": max(core["size"] for core in all_cores),
            },
            "fraction_retaining_edit_coordinate": sum(
                any(unit.startswith("d:") for unit in core["core"])
                for core in all_cores) / len(all_cores),
            "fraction_using_strict_event_subset": sum(
                sum(unit.startswith("e:") for unit in core["core"]) < HORIZON
                for core in all_cores) / len(all_cores),
        },
        "interpretation_scope": (
            "exact descriptive characterization of the selected changed-decision "
            "operation-window pairs in one retrospective frozen corpus; generic "
            "AXp representation; no external-generalization or novelty claim"),
    }


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    base, variants, cases, input_hashes = enumerate_changed_windows()
    rows = []
    for operation in OPERATIONS:
        new_policy, changes = updated_policy(base, operation)
        change = changes[0]
        edit_unit = f"d:{change['rule_id']}.{change['field']}"
        for candidate_index, case in enumerate(cases[operation]):
            units, table = paired_truth_table(case["trace"], base, new_policy,
                                              edit_unit)
            target = case["target"]
            if table[(1,) * len(units)] != target:
                raise AssertionError("factual ordered pair mismatch")
            family = minimal_family(units, table, target)
            if not family:
                raise AssertionError("no sufficient factual-coordinate set")
            certificates = []
            for core in family:
                witnesses = {}
                for position in sorted(core):
                    witness = deletion_witness(units, table, target,
                                               core - {position})
                    if witness is None:
                        raise AssertionError("minimality witness missing")
                    witnesses[units[position]] = {
                        "retained_assignment": witness[0],
                        "resulting_pair": witness[1],
                    }
                core_names = [units[position] for position in sorted(core)]
                if edit_unit not in core_names:
                    raise AssertionError("edit-coordinate invariant violated")
                certificates.append({"core": core_names, "size": len(core),
                                    "deletion_witnesses": witnesses})
            rows.append({
                "operation": operation,
                "candidate_index": candidate_index,
                "seed": case["seed"],
                "event_index": case["event_index"],
                "event_id": case["event_id"],
                "horizon": HORIZON,
                "target_ordered_alert_pair": list(target),
                "edit_unit": edit_unit,
                "units": units,
                "intervention_assignments": len(table),
                "minimal_paired_explanation_family": certificates,
            })
    summary = summarize(rows)
    output_path = OUT / "paired_explanations.json"
    summary_path = OUT / "summary.json"
    output_path.write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n",
                           encoding="utf-8", newline="\n")
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
                            encoding="utf-8", newline="\n")
    manifest = {
        "protocol": "audit/PAIRED_DIFFERENTIAL_FULL_COHORT_PROTOCOL_2026-11-30.md",
        "input_sha256": input_hashes,
        "source_sha256": digest(Path(__file__)),
        "verifier_sha256": digest(ROOT / "experiments" /
                                   "verify_policy_differential_full_cohort.py"),
        "policy": "local_lab_adapter.lab_policy(version=1)",
        "operations": list(OPERATIONS),
        "expected_operation_window_counts": EXPECTED_COUNTS,
        "candidate_selection": "all five-event suffix windows whose decisions differ; no labels used for inclusion",
        "horizon": HORIZON,
        "output_sha256": {output_path.name: digest(output_path),
                          summary_path.name: digest(summary_path)},
    }
    (OUT / "protocol_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8", newline="\n")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
