from __future__ import annotations

import importlib.util
import io
from pathlib import Path
import sys
import zipfile


ROOT = Path(__file__).resolve().parents[1]


def load_module(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def test_recording_entries_isolated_by_manifest_scenario():
    evaluation = load_module("lidds_evaluation_scenario_test", "experiments/revision_lidds_evaluation.py")
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as outer:
        for scenario in ("CVE-2020-23839", "CVE-2014-0160"):
            outer.writestr(f"{scenario}/training/train.zip", b"placeholder")
            outer.writestr(f"{scenario}/validation/validation.zip", b"placeholder")
            outer.writestr(f"{scenario}/test/normal/test.zip", b"placeholder")
    archive.seek(0)
    with zipfile.ZipFile(archive) as outer:
        selected = evaluation.recording_entries(outer, "test", "CVE-2014-0160")
        assert [entry.filename for entry in selected] == ["CVE-2014-0160/test/normal/test.zip"]
        assert len(evaluation.recording_entries(outer, "training", "CVE-2020-23839")) == 1


def test_new_scenario_requires_explicit_output_to_protect_historical_results(tmp_path: Path):
    evaluation = load_module("lidds_evaluation_output_test", "experiments/revision_lidds_evaluation.py")
    manifest = tmp_path / "manifest.json"
    manifest.write_text('{"scenario":"CVE-2014-0160"}', encoding="utf-8")
    try:
        evaluation.resolve_output(manifest, None)
    except ValueError as exc:
        assert "Pass --output explicitly" in str(exc)
    else:
        raise AssertionError("A non-default scenario must require an explicit output path")
    chosen = tmp_path / "lidds_second_scenario"
    assert evaluation.resolve_output(manifest, chosen) == chosen


def test_outer_archive_audit_infers_scenario_and_rejects_mismatch(tmp_path: Path, monkeypatch):
    auditor = load_module("lidds_outer_audit_scenario_test", "experiments/revision_lidds_outer_archive_audit.py")
    archive_path = tmp_path / "scenario.zip"
    with zipfile.ZipFile(archive_path, "w") as outer:
        for split, path in (
            ("training", "CVE-2014-0160/training/train.zip"),
            ("validation", "CVE-2014-0160/validation/validation.zip"),
            ("test", "CVE-2014-0160/test/normal/test.zip"),
        ):
            inner = io.BytesIO()
            with zipfile.ZipFile(inner, "w") as recording:
                stem = Path(path).stem
                for suffix in (".json", ".sc", ".pcap", ".res"):
                    recording.writestr(stem + suffix, b"x")
            outer.writestr(path, inner.getvalue())

    output = tmp_path / "manifest.json"
    monkeypatch.setattr(sys, "argv", ["audit", str(archive_path), "--output", str(output)])
    auditor.main()
    import json
    manifest = json.loads(output.read_text(encoding="utf-8"))
    assert manifest["scenario"] == "CVE-2014-0160"
    assert manifest["status"] == "pass"

    monkeypatch.setattr(sys, "argv", ["audit", str(archive_path), "--output", str(output), "--scenario", "CVE-2020-23839"])
    try:
        auditor.main()
    except ValueError as exc:
        assert "does not match archive roots" in str(exc)
    else:
        raise AssertionError("Mismatched explicit scenario should be rejected")
