import json
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from darpa_adapter import iter_events


def _fixture(tmp_path, timestamp_marker='present', timestamp_value=1_000_000_000):
    db = tmp_path / 'entities.sqlite'
    with sqlite3.connect(db) as con:
        con.execute('CREATE TABLE entity(uuid TEXT PRIMARY KEY, type TEXT, path TEXT, meta TEXT)')
    source = tmp_path / 'events.jsonl'
    obj = {'uuid': 'event-1', 'subject': 'subject-1', 'predicateObject': 'object-1',
           'type': 'EVENT_READ'}
    if timestamp_marker == 'present':
        obj['timestampNanos'] = timestamp_value
    elif timestamp_marker == 'null':
        obj['timestampNanos'] = None
    record = {'datum': {'com.bbn.tc.schema.avro.cdm18.Event': obj}}
    source.write_text(json.dumps(record) + '\n', encoding='utf-8')
    return source, db


@pytest.mark.parametrize('limit', [-1, True, 1.5, '2'])
def test_max_events_rejects_invalid_values(tmp_path, limit):
    source, db = _fixture(tmp_path)
    with pytest.raises(ValueError, match='max_events'):
        list(iter_events([source], db, max_events=limit))


def test_zero_event_limit_does_not_open_inputs(tmp_path):
    assert list(iter_events([tmp_path / 'missing.jsonl'], tmp_path / 'missing.sqlite',
                             max_events=0)) == []


def test_event_limit_emits_exactly_requested_count(tmp_path):
    source, db = _fixture(tmp_path)
    row = json.loads(source.read_text(encoding='utf-8'))
    source.write_text((json.dumps(row) + '\n') * 2, encoding='utf-8')
    assert len(list(iter_events([source], db, max_events=1))) == 1


@pytest.mark.parametrize('timestamp', ['NaN', 'Infinity', '-Infinity', True, 'bad'])
def test_present_invalid_timestamp_is_rejected(tmp_path, timestamp):
    source, db = _fixture(tmp_path, timestamp_value=timestamp)
    with pytest.raises(ValueError, match='timestampNanos'):
        list(iter_events([source], db))


def test_missing_timestamp_keeps_deterministic_ordinal_fallback(tmp_path):
    source, db = _fixture(tmp_path, timestamp_marker='null')
    events = list(iter_events([source], db))
    assert len(events) == 1
    assert events[0].ts == 0.0


@pytest.mark.parametrize('malicious_ids', [['id'], {1}, 'id'])
def test_malicious_ids_rejects_non_string_set_values(tmp_path, malicious_ids):
    source, db = _fixture(tmp_path)
    with pytest.raises(TypeError, match='malicious_ids'):
        list(iter_events([source], db, malicious_ids=malicious_ids))
