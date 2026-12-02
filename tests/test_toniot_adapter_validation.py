import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))
import toniot_adapter as adapter


def _frame():
    row = {name: 10 for name in adapter.FC}
    row.update(dt=pd.Timestamp('2025-01-01T00:00:00'), label=0, type='normal')
    return pd.DataFrame([row])


def test_valid_row_is_preserved():
    events = adapter.to_events(_frame())
    assert len(events) == 1
    assert events[0].malicious == 0
    assert events[0].attrs[adapter.FC[0]] == 10
    assert events[0].ts == 0.0


@pytest.mark.parametrize('bad_value', [float('nan'), float('inf'), 1.5, 'bad', True])
def test_register_values_reject_nonfinite_fractional_or_boolean(tmp_path, bad_value):
    df = _frame()
    df[adapter.FC[0]] = pd.Series([bad_value], dtype=object)
    with pytest.raises(ValueError, match=adapter.FC[0]):
        adapter.to_events(df)


@pytest.mark.parametrize('bad_label', [-1, 2, 0.5, 'bad', True])
def test_labels_must_be_binary_integers(bad_label):
    df = _frame()
    df['label'] = pd.Series([bad_label], dtype=object)
    with pytest.raises(ValueError, match='label'):
        adapter.to_events(df)


def test_unparsed_or_string_timestamps_are_rejected():
    df = _frame()
    df.loc[0, 'dt'] = pd.NaT
    with pytest.raises(ValueError, match='timestamps'):
        adapter.to_events(df)
    df = _frame()
    df['dt'] = df['dt'].astype(str)
    with pytest.raises(TypeError, match='datetime'):
        adapter.to_events(df)


def test_invalid_csv_datetime_is_not_replaced_by_row_number(tmp_path):
    path = tmp_path / 'bad.csv'
    path.write_text('date,time\ninvalid,00:00:00\n', encoding='utf-8')
    with pytest.raises(ValueError, match='date/time'):
        adapter.load(path)


def test_missing_required_csv_columns_are_reported(tmp_path):
    path = tmp_path / 'bad.csv'
    path.write_text('time\n00:00:00\n', encoding='utf-8')
    with pytest.raises(ValueError, match='missing columns'):
        adapter.load(path)


def test_training_policy_rejects_nonbinary_label():
    df = _frame()
    df.loc[0, 'label'] = 3
    with pytest.raises(ValueError, match='label'):
        adapter.derive_policy_from_training_normal(df)
