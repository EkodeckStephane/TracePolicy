"""Corrected full-cohort paired certificate analysis with variable startup windows."""
from __future__ import annotations

import hashlib
import json
import statistics
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "experiments")]
import revision_policy_differential_full_cohort as core
from revision_policy_evolution import updated_policy

OUT = ROOT / "results" / "revision" / "policy_evolution_differential_full_v2"


def digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def describe(values):
    return {"min": min(values), "median": statistics.median(values),
            "max": max(values)}


def summarize(rows):
    by_operation = {}
    pooled = []
    for operation in core.OPERATIONS:
        op_rows = [row for row in rows if row["operation"] == operation]
        certificates = [cert for row in op_rows
                        for cert in row["minimal_paired_explanation_family"]]
        sizes = [cert["size"] for cert in certificates]
        event_counts = [sum(unit.startswith("e:") for unit in cert["core"])
                        for cert in certificates]
        current = [row["current_event_unit"] in cert["core"]
                   for row in op_rows
                   for cert in row["minimal_paired_explanation_family"]]
        edit = [row["edit_unit"] in cert["core"]
                for row in op_rows
                for cert in row["minimal_paired_explanation_family"]]
        by_operation[operation] = {
            "operation_window_pairs": len(op_rows),
            "actual_window_length_distribution": dict(sorted(Counter(
                str(row["window_length"]) for row in op_rows).items())),
            "assignment_count_distribution": dict(sorted(Counter(
                str(row["intervention_assignments"]) for row in op_rows).items())),
            "total_minimal_certificates": len(certificates),
            "alternatives_per_pair": describe([
                len(row["minimal_paired_explanation_family"]) for row in op_rows]),
            "certificate_cardinality": describe(sizes),
            "retained_event_positions": describe(event_counts),
            "fraction_retaining_current_event": sum(current) / len(current),
            "fraction_retaining_edit_coordinate": sum(edit) / len(edit),
            "fraction_using_strict_event_subset": sum(
                sum(unit.startswith("e:") for unit in cert["core"])
                < row["window_length"]
                for row in op_rows
                for cert in row["minimal_paired_explanation_family"]
            ) / len(certificates),
        }
        pooled.extend((row, cert) for row in op_rows
                      for cert in row["minimal_paired_explanation_family"])
    return {
        "operation_window_pairs": len(rows),
        "known_operation_window_counts_match": {
            op: by_operation[op]["operation_window_pairs"] == core.EXPECTED_COUNTS[op]
            for op in core.OPERATIONS
        },
        "target": "factual ordered pair (old-policy decision, updated-policy decision)",
        "by_operation": by_operation,
        "pooled": {
            "total_minimal_certificates": len(pooled),
            "actual_window_length_distribution": dict(sorted(Counter(
                str(row["window_length"]) for row, _ in pooled).items())),
            "assignment_count_distribution": dict(sorted(Counter(
                str(row["intervention_assignments"]) for row, _ in pooled).items())),
            "certificate_cardinality": describe([cert["size"] for _, cert in pooled]),
            "fraction_retaining_current_event": sum(
                row["current_event_unit"] in cert["core"] for row, cert in pooled
            ) / len(pooled),
            "fraction_retaining_edit_coordinate": sum(
                row["edit_unit"] in cert["core"] for row, cert in pooled
            ) / len(pooled),
            "fraction_using_strict_event_subset": sum(
                sum(unit.startswith("e:") for unit in cert["core"]) < row["window_length"]
                for row, cert in pooled
            ) / len(pooled),
        },
        "interpretation_scope": (
            "exact characterization of selected changed-decision operation-window "
            "pairs in one retrospective corpus; generic AXp representation; "
            "no external-generalization or novelty claim"),
    }


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    base, variants, cases, input_hashes = core.enumerate_changed_windows()
    rows = []
    for operation in core.OPERATIONS:
        new_policy, changes = updated_policy(base, operation)
        change = changes[0]
        edit_unit = f"d:{change['rule_id']}.{change['field']}"
        for candidate_index, case in enumerate(cases[operation]):
            units, table = core.paired_truth_table(case["trace"], base,
                                                  new_policy, edit_unit)
            target = case["target"]
            family = core.minimal_family(units, table, target)
            certs = []
            for selected in family:
                witnesses = {}
                for position in sorted(selected):
                    witness = core.deletion_witness(
                        units, table, target, selected - {position})
                    if witness is None:
                        raise AssertionError("minimality witness missing")
                    witnesses[units[position]] = {
                        "retained_assignment": witness[0],
                        "resulting_pair": witness[1],
                    }
                names = [units[position] for position in sorted(selected)]
                if edit_unit not in names:
                    raise AssertionError("edit-coordinate invariant violated")
                certs.append({"core": names, "size": len(names),
                              "deletion_witnesses": witnesses})
            rows.append({
                "operation": operation,
                "candidate_index": candidate_index,
                "seed": case["seed"],
                "event_index": case["event_index"],
                "event_id": case["event_id"],
                "window_length": len(case["trace"]),
                "horizon": core.HORIZON,
                "current_event_unit": f"e:{len(case['trace']) - 1}",
                "target_ordered_alert_pair": list(target),
                "edit_unit": edit_unit,
                "units": units,
                "intervention_assignments": len(table),
                "minimal_paired_explanation_family": certs,
            })
    summary = summarize(rows)
    result_path = OUT / "paired_explanations.json"
    summary_path = OUT / "summary.json"
    result_path.write_text(json.dumps(rows, indent=2, ensure_ascii=False) + "\n",
                           encoding="utf-8", newline="\n")
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
                            encoding="utf-8", newline="\n")
    manifest = {
        "protocol": "audit/PAIRED_DIFFERENTIAL_FULL_COHORT_PROTOCOL_V2_2026-11-30.md",
        "protocol_sha256": digest(ROOT / "audit" /
                                   "PAIRED_DIFFERENTIAL_FULL_COHORT_PROTOCOL_V2_2026-11-30.md"),
        "analysis_status": "post hoc exploratory correction after inspection of invalidated v1 outputs; not confirmatory",
        "input_sha256": input_hashes,
        "runner_sha256": digest(Path(__file__)),
        "core_engine_sha256": digest(ROOT / "experiments" /
                                      "revision_policy_differential_full_cohort.py"),
        "verifier_sha256": digest(ROOT / "experiments" /
                                   "verify_policy_differential_full_cohort_v2.py"),
        "update_source_sha256": digest(ROOT / "experiments" /
                                        "revision_policy_evolution.py"),
        "policy": "local_lab_adapter.lab_policy(version=1)",
        "expected_operation_window_counts": core.EXPECTED_COUNTS,
        "window_semantics": "available suffix length min(5, event_index+1); do not left-pad startup windows",
        "output_sha256": {result_path.name: digest(result_path),
                          summary_path.name: digest(summary_path)},
    }
    (OUT / "protocol_manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8", newline="\n")
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
