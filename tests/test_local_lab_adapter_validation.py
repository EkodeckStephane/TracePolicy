import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
from local_lab_adapter import load_gateway_events


_DEFAULT = object()


def _source(tmp_path, record=_DEFAULT, text=None):
    path = tmp_path / 'gateway.jsonl'
    if text is None:
        text = json.dumps(record if record is not _DEFAULT else {
            'sid': 's1', 'path': '/login', 'status': 200, 'ts': 1.25
        })
    path.write_text(text + '\n', encoding='utf-8')
    return path


def test_valid_record_and_truth_are_preserved(tmp_path):
    path = _source(tmp_path)
    events = load_gateway_events(path, {'s1': {'label': 1, 'scenario': 'login-test'}})
    assert len(events) == 1
    assert events[0].eid == 's1'
    assert events[0].ts == 1.25
    assert events[0].malicious == 1
    assert events[0].attack_type == 'login-test'


def test_missing_timestamp_uses_line_ordinal_fallback(tmp_path):
    path = _source(tmp_path, {'sid': 's1', 'path': '/public', 'status': 200})
    assert load_gateway_events(path, {})[0].ts == 1.0


@pytest.mark.parametrize('timestamp', [True, 'NaN', 'Infinity', 'bad'])
def test_invalid_timestamp_rejected_with_location(tmp_path, timestamp):
    path = _source(tmp_path, {'sid': 's1', 'ts': timestamp})
    with pytest.raises(ValueError, match='timestamp'):
        load_gateway_events(path, {})


@pytest.mark.parametrize('record', [[], 'event', None])
def test_non_object_json_record_rejected(tmp_path, record):
    path = _source(tmp_path, record)
    with pytest.raises(TypeError, match='must be an object'):
        load_gateway_events(path, {})


@pytest.mark.parametrize('record', [
    {'sid': 4}, {'path': 4}, {'status': True}, {'status': 200.5}
])
def test_malformed_event_fields_rejected(tmp_path, record):
    path = _source(tmp_path, record)
    with pytest.raises((TypeError, ValueError)):
        load_gateway_events(path, {})


@pytest.mark.parametrize('truth', [[], {'s1': 1}, {1: {'label': 1}}])
def test_malformed_truth_map_rejected(tmp_path, truth):
    path = _source(tmp_path)
    with pytest.raises(TypeError, match='truth'):
        load_gateway_events(path, truth)


@pytest.mark.parametrize('label', [True, -1, 2, 0.5, 'bad'])
def test_truth_label_must_be_binary_integer(tmp_path, label):
    path = _source(tmp_path)
    with pytest.raises(ValueError, match='truth label'):
        load_gateway_events(path, {'s1': {'label': label}})


def test_non_string_truth_scenario_rejected(tmp_path):
    path = _source(tmp_path)
    with pytest.raises(TypeError, match='scenario'):
        load_gateway_events(path, {'s1': {'scenario': 3}})


def test_malformed_json_rejected_with_location(tmp_path):
    path = _source(tmp_path, text='{bad json}')
    with pytest.raises(ValueError, match='gateway.jsonl:1'):
        load_gateway_events(path, {})
