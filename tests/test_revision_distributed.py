import sys
import hashlib
import json
import os
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from trace_policy_engine import Event, Rule, Selector, Guard, PolicyVersion, ALLOW, DENY, reference_eval
from revision_distributed import JournalCoordinator, Observation, IngestionError
import revision_distributed


def policies():
    allow = Rule('allow', 0, ALLOW, Selector())
    deny = Rule('chain', 10, DENY, Selector('connect'),
                Guard(seq_actions=('read', 'exec', 'connect'), seq_horizon=3))
    return {1: PolicyVersion('lab', 1, (allow,)),
            2: PolicyVersion('lab', 2, (allow, deny))}


def observations():
    return [Observation('A', 1, 'joint', 1, Event('r', 1, 'read', 'lab', 'user')),
            Observation('B', 1, 'joint', 2, Event('x', 2, 'exec', 'lab', 'user')),
            Observation('A', 2, 'joint', 2, Event('c', 3, 'connect', 'lab', 'user'))]


def complete(coord):
    coord.watermark('A', 4, 2)
    coord.watermark('B', 4, 1)
    coord.close('A'); coord.close('B')


def test_reordering_and_delayed_duplicate_match_complete_reference():
    p = policies(); coord = JournalCoordinator(['A', 'B'], p, [(0, 1), (1.5, 2)])
    r, x, c = observations()
    coord.record(c); coord.record(x)
    complete(coord)
    assert coord.summary()['status'] == 'incomplete'
    assert coord.decisions == []  # source sequence gap blocks claimed watermark
    coord.record(r)
    assert coord.summary()['status'] == 'complete'
    assert coord.record(r) == 'duplicate'
    prefix = []
    expected = []
    for o in [r, x, c]:
        prefix.append(o.event)
        expected.append(reference_eval(prefix, p[o.policy_version]).alert_class)
    assert [d['alert_class'] for d in coord.decisions] == expected
    assert expected == ['NoAlert', 'NoAlert', 'Violation']


def test_missing_prerequisite_stays_incomplete_not_falsely_benign():
    coord = JournalCoordinator(['A', 'B'], policies(), [(0, 1), (1.5, 2)])
    _, x, c = observations()
    coord.record(x); coord.record(c); complete(coord)
    assert coord.summary()['sequence_gaps']['A'] == [1]
    assert coord.summary()['status'] == 'incomplete'
    assert coord.decisions == []


def test_conflicting_duplicate_invalidates_run():
    coord = JournalCoordinator(['A', 'B'], policies(), [(0, 1), (1.5, 2)])
    r, _, _ = observations(); coord.record(r)
    changed = Observation('A', 1, 'joint', 1, Event('r', 1, 'write', 'lab', 'user'))
    with pytest.raises(IngestionError, match='conflicting duplicate'):
        coord.record(changed)
    assert coord.summary()['errors']


def test_late_event_contradicting_watermark_is_not_silently_appended():
    coord = JournalCoordinator(['A', 'B'], policies(), [(0, 1), (1.5, 2)])
    r, x, _ = observations(); coord.record(r); coord.record(x)
    coord.watermark('A', 2.5, 1); coord.watermark('B', 2.5, 1)
    late = Observation('A', 2, 'joint', 2, Event('late', 2.2, 'connect', 'lab', 'user'))
    with pytest.raises(IngestionError, match='contradicts source watermark'):
        coord.record(late)
    assert len(coord.decisions) == 2


def test_policy_binding_and_trace_scope_are_enforced():
    coord = JournalCoordinator(['A', 'B'], policies(), [(0, 1), (1.5, 2)])
    r, x, c = observations()
    with pytest.raises(IngestionError, match='policy version'):
        coord.record(Observation('A', 2, 'joint', 1, c.event))
    coord = JournalCoordinator(['A', 'B'], policies(), [(0, 1), (1.5, 2)])
    coord.record(r); coord.record(x)
    coord.record(Observation('A', 2, 'different_session', 2, c.event))
    complete(coord)
    assert coord.decisions[-1]['alert_class'] == 'NoAlert'


def test_declared_lateness_budget_fails_closed():
    coord = JournalCoordinator(['A', 'B'], policies(), [(0, 1), (1.5, 2)], .5)
    r, _, _ = observations()
    with pytest.raises(IngestionError, match='lateness budget'):
        coord.record(r, received_at=1.6)
    assert coord.summary()['status'] == 'incomplete'
    assert coord.summary()['observed'] == 0


def test_checkpoint_replay_and_idempotent_delivery(tmp_path):
    p = policies(); coord = JournalCoordinator(['A', 'B'], p, [(0, 1), (1.5, 2)])
    r, x, c = observations()
    coord.record(c); coord.record(x)
    coord.watermark('A', 4, 2); coord.watermark('B', 4, 1)
    checkpoint = tmp_path / 'checkpoint.json'; coord.checkpoint(checkpoint)
    restored = JournalCoordinator.restore(checkpoint, p)
    restored.record(r); complete(restored)
    expected = restored.summary()
    restored.checkpoint(checkpoint)
    replayed = JournalCoordinator.restore(checkpoint, p)
    assert replayed.summary() == expected
    replayed.record(c)
    assert replayed.decisions == expected['decisions']
    altered = policies(); altered[2] = PolicyVersion('lab', 2, (Rule('other', 0, ALLOW, Selector()),))
    with pytest.raises(IngestionError, match='immutable policies'):
        JournalCoordinator.restore(checkpoint, altered)


def test_checkpoint_syncs_file_before_replace_and_directory_after_on_posix(tmp_path, monkeypatch):
    import stat

    coord = JournalCoordinator(['A', 'B'], policies(), [(0, 1)])
    checkpoint = tmp_path / 'checkpoint.json'
    calls = []
    real_fsync = os.fsync
    real_replace = os.replace

    def record_fsync(fd):
        kind = 'directory' if stat.S_ISDIR(os.fstat(fd).st_mode) else 'file'
        calls.append(('fsync', kind))
        return real_fsync(fd)

    def record_replace(source, destination):
        calls.append(('replace', Path(destination).name))
        return real_replace(source, destination)

    monkeypatch.setattr(revision_distributed.os, 'fsync', record_fsync)
    monkeypatch.setattr(revision_distributed.os, 'replace', record_replace)
    coord.checkpoint(checkpoint)

    assert calls[0] == ('fsync', 'file')
    assert calls[1] == ('replace', checkpoint.name)
    if os.name == 'posix':
        assert calls[2] == ('fsync', 'directory')
    else:
        assert len(calls) == 2
    assert JournalCoordinator.restore(checkpoint, policies()).summary()['status'] == 'incomplete'


def test_checkpoint_file_sync_failure_preserves_previous_file_and_cleans_temp(tmp_path, monkeypatch):
    coord = JournalCoordinator(['A', 'B'], policies(), [(0, 1)])
    checkpoint = tmp_path / 'checkpoint.json'
    checkpoint.write_text('previous-valid-checkpoint', encoding='utf-8')

    def fail_sync(_fd):
        raise OSError('injected file sync failure')

    monkeypatch.setattr(revision_distributed.os, 'fsync', fail_sync)
    with pytest.raises(OSError, match='injected file sync failure'):
        coord.checkpoint(checkpoint)

    assert checkpoint.read_text(encoding='utf-8') == 'previous-valid-checkpoint'
    assert list(tmp_path.glob('checkpoint.json.*.tmp')) == []


def test_checkpoint_replace_failure_preserves_previous_file_and_cleans_temp(tmp_path, monkeypatch):
    coord = JournalCoordinator(['A', 'B'], policies(), [(0, 1)])
    checkpoint = tmp_path / 'checkpoint.json'
    checkpoint.write_text('previous-valid-checkpoint', encoding='utf-8')

    def fail_replace(_source, _destination):
        raise OSError('injected atomic replace failure')

    monkeypatch.setattr(revision_distributed.os, 'replace', fail_replace)
    with pytest.raises(OSError, match='injected atomic replace failure'):
        coord.checkpoint(checkpoint)

    assert checkpoint.read_text(encoding='utf-8') == 'previous-valid-checkpoint'
    assert list(tmp_path.glob('checkpoint.json.*.tmp')) == []


@pytest.mark.skipif(os.name != 'posix', reason='POSIX directory fsync only')
def test_checkpoint_directory_sync_failure_reports_uncertain_durability(tmp_path, monkeypatch):
    coord = JournalCoordinator(['A', 'B'], policies(), [(0, 1)])
    checkpoint = tmp_path / 'checkpoint.json'
    calls = 0
    real_fsync = revision_distributed.os.fsync

    def fail_directory_sync(fd):
        nonlocal calls
        calls += 1
        if calls == 1:
            return real_fsync(fd)
        raise OSError('injected directory sync failure')

    monkeypatch.setattr(revision_distributed.os, 'fsync', fail_directory_sync)
    with pytest.raises(OSError, match='injected directory sync failure'):
        coord.checkpoint(checkpoint)

    # Replacement has happened, but the raised error means power-loss
    # persistence of the directory entry could not be confirmed.
    assert JournalCoordinator.restore(checkpoint, policies()).summary()['status'] == 'incomplete'
    assert list(tmp_path.glob('checkpoint.json.*.tmp')) == []


def _rewrite_checkpoint(checkpoint, mutate, *, resign=True):
    value = json.loads(checkpoint.read_text(encoding='utf-8'))
    mutate(value)
    if resign:
        payload = {key: item for key, item in value.items() if key != 'sha256'}
        value['sha256'] = hashlib.sha256(
            revision_distributed.canonical(payload).encode('utf-8')).hexdigest()
    checkpoint.write_text(revision_distributed.canonical(value), encoding='utf-8')


def test_checkpoint_restore_rejects_truncation_and_checksum_corruption(tmp_path):
    coord = JournalCoordinator(['A', 'B'], policies(), [(0, 1)])
    checkpoint = tmp_path / 'checkpoint.json'
    coord.checkpoint(checkpoint)
    checkpoint.write_text('{"schema":', encoding='utf-8')
    with pytest.raises(IngestionError, match='unreadable or invalid JSON'):
        JournalCoordinator.restore(checkpoint, policies())

    coord.checkpoint(checkpoint)
    _rewrite_checkpoint(checkpoint, lambda value: value.update(duplicates=1), resign=False)
    with pytest.raises(IngestionError, match='checksum mismatch'):
        JournalCoordinator.restore(checkpoint, policies())


def test_legacy_checkpoint_restores_and_rewrites_as_schema_two(tmp_path):
    coord = JournalCoordinator(['A', 'B'], policies(), [(0, 1)])
    r, _, _ = observations()
    coord.record(r)
    checkpoint = tmp_path / 'checkpoint.json'
    coord.checkpoint(checkpoint)
    value = json.loads(checkpoint.read_text(encoding='utf-8'))
    value['schema'] = 1
    value.pop('sha256')
    checkpoint.write_text(revision_distributed.canonical(value), encoding='utf-8')
    restored = JournalCoordinator.restore(checkpoint, policies())
    assert restored.summary()['observed'] == 1
    restored.checkpoint(checkpoint)
    migrated = json.loads(checkpoint.read_text(encoding='utf-8'))
    assert migrated['schema'] == 2
    assert isinstance(migrated['sha256'], str)


@pytest.mark.parametrize(('mutate', 'message'), [
    (lambda value: value.update(schema=99), 'unsupported checkpoint schema'),
    (lambda value: value.update(records=[{'source': 'A'}]), 'malformed records'),
    (lambda value: value.update(watermarks={'A': [], 'B': [], 'extra': []}),
     'malformed records'),
    (lambda value: value.update(closed=['unknown']), 'unknown closed source'),
])
def test_checkpoint_restore_rejects_resigned_invalid_state(tmp_path, mutate, message):
    coord = JournalCoordinator(['A', 'B'], policies(), [(0, 1)])
    checkpoint = tmp_path / 'checkpoint.json'
    coord.checkpoint(checkpoint)
    _rewrite_checkpoint(checkpoint, mutate)
    with pytest.raises(IngestionError, match=message):
        JournalCoordinator.restore(checkpoint, policies())


@pytest.mark.parametrize('sources', ['AB', ['A', 1], ['']])
def test_constructor_rejects_malformed_source_domains(sources):
    with pytest.raises((TypeError, ValueError)):
        JournalCoordinator(sources, policies(), [(0, 1)])


@pytest.mark.parametrize('schedule', [[(True, 1)], [(float('nan'), 1)], [(0, True)], [(0, 99)]])
def test_constructor_rejects_malformed_policy_schedules(schedule):
    with pytest.raises(ValueError, match='schedule'):
        JournalCoordinator(['A'], policies(), schedule)


@pytest.mark.parametrize('budget', [True, -1, float('inf'), '1'])
def test_constructor_rejects_invalid_lateness_budgets(budget):
    with pytest.raises(ValueError, match='lateness'):
        JournalCoordinator(['A'], policies(), [(0, 1)], budget)


@pytest.mark.parametrize('observation', [
    None,
    Observation('A', True, 'x', 1, Event('e', 0, 'a', 'r', 's')),
    Observation('A', 1, [], 1, Event('e', 0, 'a', 'r', 's')),
    Observation('A', 1, 'x', True, Event('e', 0, 'a', 'r', 's')),
])
def test_record_rejects_malformed_observation_before_storing(observation):
    coord = JournalCoordinator(['A'], policies(), [(0, 1)])
    with pytest.raises(IngestionError, match='Observation|fields'):
        coord.record(observation)
    assert coord.summary()['observed'] == 0


@pytest.mark.parametrize('received_at', [True, float('nan'), float('inf'), '2'])
def test_record_rejects_invalid_receive_timestamps(received_at):
    coord = JournalCoordinator(['A'], policies(), [(0, 1)])
    event = Event('e', 0, 'read', 'lab', 'user')
    with pytest.raises(IngestionError, match='received_at'):
        coord.record(Observation('A', 1, 'x', 1, event), received_at=received_at)
    assert coord.summary()['observed'] == 0


@pytest.mark.parametrize('args', [
    ([], 0, 0), ('A', True, 0), ('A', 0, True), ('A', 0, 0.5),
    ('A', float('nan'), 0), ('A', float('inf'), 0),
])
def test_watermark_rejects_invalid_source_time_or_sequence(args):
    coord = JournalCoordinator(['A'], policies(), [(0, 1)])
    with pytest.raises(IngestionError, match='watermark'):
        coord.watermark(*args)
    assert coord.watermarks['A'] == []


def test_record_rolls_back_when_replay_evaluation_raises(monkeypatch):
    coord = JournalCoordinator(['A'], policies(), [(0, 1)])
    coord.watermark('A', 1, 1)
    event = Event('e', 1, 'read', 'lab', 'user')
    def fail(*args):
        raise RuntimeError('injected replay failure')
    monkeypatch.setattr(revision_distributed, 'reference_eval', fail)
    with pytest.raises(RuntimeError, match='injected'):
        coord.record(Observation('A', 1, 'x', 1, event))
    assert coord.records == {}
    assert coord.slots == {}
    assert coord.prefixes == {}
    assert coord.decisions == []
    assert coord.committed_ids == set()
    assert coord.cutoff == float('-inf')


def test_watermark_replay_is_atomic_after_partial_calculation(monkeypatch):
    coord = JournalCoordinator(['A'], policies(), [(0, 1)])
    coord.record(Observation('A', 1, 'x', 1, Event('e1', 1, 'read', 'lab', 'user')))
    coord.record(Observation('A', 2, 'x', 1, Event('e2', 2, 'read', 'lab', 'user')))
    original = revision_distributed.reference_eval
    calls = 0
    def fail_second(*args):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError('injected second replay failure')
        return original(*args)
    monkeypatch.setattr(revision_distributed, 'reference_eval', fail_second)
    with pytest.raises(RuntimeError, match='second replay'):
        coord.watermark('A', 2, 2)
    assert coord.watermarks['A'] == []
    assert coord.prefixes == {}
    assert coord.decisions == []
    assert coord.committed_ids == set()
    assert coord.cutoff == float('-inf')
    assert set(coord.records) == {'e1', 'e2'}
    assert calls == 2
