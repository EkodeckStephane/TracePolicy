"""Exhaustive finite check of the separated-core union characterization."""

from itertools import combinations


def sufficient(f, fixed_mask):
    """Whether fixing the selected factual-1 coordinates forces class 1."""
    return all(f(assignment) == 1
               for assignment in range(16)
               if assignment & fixed_mask == fixed_mask)


def minimal_cores(f, coordinates, fixed_context):
    cores = []
    for size in range(len(coordinates) + 1):
        for selected in combinations(coordinates, size):
            mask = fixed_context
            for bit in selected:
                mask |= 1 << bit
            if sufficient(f, mask) and not any(
                all(bit in selected for bit in core) for core in cores
            ):
                cores.append(selected)
    return cores


def test_union_of_separate_minimal_cores_is_sufficient_iff_joint_minimal():
    """Check all 4-variable Boolean classifiers with factual assignment 1111.

    Coordinates 0–1 are event units and 2–3 are rule units. The separated
    domains fix the other partition to its factual value. This exhaustively
    checks all 2^15 eligible truth tables and every pair of separated cores.
    """
    event_coordinates = (0, 1)
    rule_coordinates = (2, 3)
    event_context = 0b1100
    rule_context = 0b0011
    checked_functions = checked_pairs = 0

    for truth_table in range(1 << 16):
        # All factual retention coordinates equal 1 and must preserve target 1.
        if not (truth_table >> 15) & 1:
            continue
        f = lambda assignment, table=truth_table: (table >> assignment) & 1
        event_cores = minimal_cores(f, event_coordinates, event_context)
        rule_cores = minimal_cores(f, rule_coordinates, rule_context)
        joint_cores = minimal_cores(f, range(4), 0)
        joint_core_masks = {
            sum(1 << coordinate for coordinate in core) for core in joint_cores
        }
        checked_functions += 1

        for event_core in event_cores:
            for rule_core in rule_cores:
                selected_mask = sum(1 << coordinate for coordinate in event_core + rule_core)
                assert sufficient(f, selected_mask) == (selected_mask in joint_core_masks)
                checked_pairs += 1

    assert checked_functions == 1 << 15
    assert checked_pairs > 0
