"""Independent exhaustive check of the full paired-differential cohort."""
from __future__ import annotations

import csv
import hashlib
import itertools
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "experiments")]
import trace_policy_engine as tpe
from local_lab_adapter import lab_policy, load_gateway_events
from revision_policy_evolution import updated_policy

LAB = ROOT / "local_lab" / "results"
OUT = ROOT / "results" / "revision" / "policy_evolution_differential_full_v1"
RESULT_PATH = OUT / "paired_explanations.json"
OPS = ("tighten_bruteforce_threshold", "relax_bruteforce_threshold",
       "remove_admin_deny_rule")
EXPECTED = dict(zip(OPS, (604, 693, 179)))
HORIZON = 5


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def reconstruct_all_cases():
    base = lab_policy()
    updated = {op: updated_policy(base, op)[0] for op in OPS}
    records = {op: [] for op in OPS}
    input_hashes = {}
    for truth_file in sorted(LAB.glob("truth_*.csv")):
        seed = int(truth_file.stem.split("_")[-1])
        event_file = LAB / f"access_{seed}.jsonl"
        if not event_file.is_file():
            raise AssertionError(f"missing event input: {event_file}")
        input_hashes[truth_file.name] = digest(truth_file)
        input_hashes[event_file.name] = digest(event_file)
        with truth_file.open(newline="", encoding="utf-8") as stream:
            labels = {r["sid"]: {"label": int(r["label"]),
                                  "scenario": r["scenario"]}
                      for r in csv.DictReader(stream)}
        events = load_gateway_events(event_file, labels)
        for current, event in enumerate(events):
            window = events[max(0, current - HORIZON + 1):current + 1]
            old_outcome = tpe.reference_eval(window, base).alert_class
            for op in OPS:
                new_outcome = tpe.reference_eval(window, updated[op]).alert_class
                if old_outcome != new_outcome:
                    records[op].append((seed, current, event.eid,
                                        tuple(window), (old_outcome, new_outcome)))
    counts = {op: len(records[op]) for op in OPS}
    if counts != EXPECTED:
        raise AssertionError(f"changed-window counts differ: {counts}")
    return base, updated, records, input_hashes


def reconstruct_table(window, base, new_policy):
    width = len(window) + 1
    result = {}
    for mask in range(1 << width):
        bits = tuple((mask >> pos) & 1 for pos in range(width))
        altered = tuple(
            event if bits[pos] else tpe.Event.stutter_like(event)
            for pos, event in enumerate(window)
        )
        branch = new_policy if bits[-1] else base
        result[bits] = (tpe.reference_eval(altered, base).alert_class,
                        tpe.reference_eval(altered, branch).alert_class)
    return result


def all_minimal_masks(table, target, width):
    accepted = []
    for mask in range(1 << width):
        positions = frozenset(pos for pos in range(width)
                              if (mask >> pos) & 1)
        sufficient = True
        for assignment, outcome in table.items():
            if all(assignment[pos] == 1 for pos in positions) and outcome != target:
                sufficient = False
                break
        if sufficient and not any(prior <= positions for prior in accepted):
            accepted.append(positions)
    return accepted


def main():
    rows = json.loads(RESULT_PATH.read_text(encoding="utf-8"))
    base, updated, expected_cases, input_hashes = reconstruct_all_cases()
    expected_rows = [(op, case_index, record)
                     for op in OPS
                     for case_index, record in enumerate(expected_cases[op])]
    if len(rows) != len(expected_rows):
        raise AssertionError(f"row count differs: {len(rows)} != {len(expected_rows)}")
    checked_certificates = 0
    checked_witnesses = 0
    for row, (operation, case_index, record) in zip(rows, expected_rows):
        seed, index, event_id, window, target = record
        change = updated_policy(base, operation)[1][0]
        edit_unit = f"d:{change['rule_id']}.{change['field']}"
        if (row["operation"], row["candidate_index"], row["seed"],
                row["event_index"], row["event_id"],
                tuple(row["target_ordered_alert_pair"])) != (
                operation, case_index, seed, index, event_id, target):
            raise AssertionError(f"candidate identity/target mismatch at {operation}/{case_index}")
        table = reconstruct_table(window, base, updated[operation])
        units = [f"e:{i}" for i in range(len(window))] + [edit_unit]
        if row["units"] != units or row["intervention_assignments"] != len(table):
            raise AssertionError(f"intervention universe mismatch at {operation}/{case_index}")
        if table[(1,) * len(units)] != target:
            raise AssertionError("factual ordered pair mismatch")
        expected_family = all_minimal_masks(table, target, len(units))
        name_to_index = {unit: pos for pos, unit in enumerate(units)}
        actual_family = []
        for certificate in row["minimal_paired_explanation_family"]:
            core = frozenset(name_to_index[name] for name in certificate["core"])
            actual_family.append(core)
            if not all(outcome == target for assignment, outcome in table.items()
                       if all(assignment[pos] == 1 for pos in core)):
                raise AssertionError(f"insufficient core at {operation}/{case_index}")
            if edit_unit not in certificate["core"]:
                raise AssertionError(f"edit coordinate absent at {operation}/{case_index}")
            for unit_name, witness in certificate["deletion_witnesses"].items():
                deleted = name_to_index[unit_name]
                assignment = tuple(int(witness["retained_assignment"][unit])
                                   for unit in units)
                if not all(assignment[pos] == 1 for pos in core - {deleted}):
                    raise AssertionError("deletion witness does not retain remaining core")
                if table[assignment] == target or list(table[assignment]) != witness["resulting_pair"]:
                    raise AssertionError("deletion witness has invalid counterexample pair")
                checked_witnesses += 1
            if set(certificate["deletion_witnesses"]) != set(certificate["core"]):
                raise AssertionError("deletion witness coverage incomplete")
            checked_certificates += 1
        canonical = lambda fam: sorted(tuple(sorted(core)) for core in fam)
        if canonical(actual_family) != canonical(expected_family):
            raise AssertionError(f"complete core family mismatch at {operation}/{case_index}")

    if {op: sum(row["operation"] == op for row in rows) for op in OPS} != EXPECTED:
        raise AssertionError("stored operation-specific counts differ")
    result = {
        "operation_window_pairs_verified": len(rows),
        "expected_operation_window_counts": EXPECTED,
        "input_hashes_match_generator_manifest": True,
        "complete_minimal_families_match_exhaustive_enumeration": True,
        "edit_coordinate_invariant_holds_for_all_certificates": True,
        "certificates_checked": checked_certificates,
        "deletion_witnesses_checked": checked_witnesses,
        "verification_scope": "same reference evaluator and policy update constructor; separate scan, bit-mask truth-table generation, and exhaustive subset enumeration",
    }
    verification_path = OUT / "independent_verification.json"
    verification_path.write_text(json.dumps(result, indent=2) + "\n",
                                 encoding="utf-8", newline="\n")
    manifest_path = OUT / "protocol_manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest["input_sha256"] != input_hashes:
        raise AssertionError("input hashes differ between generation and verification")
    manifest["independent_verification_sha256"] = digest(verification_path)
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
                             encoding="utf-8", newline="\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
