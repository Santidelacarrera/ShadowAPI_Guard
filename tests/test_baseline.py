"""Baselines: accept today's findings, fail only on new ones (ADR 0009)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from shadowapi_guard.baseline import load_baseline
from shadowapi_guard.cli import main
from shadowapi_guard.errors import InputError

from .conftest import AUTH

Writer = Callable[[list[dict[str, Any]]], Path]


def _scan(spec: Path, traffic: Path, *extra: str) -> int:
    return main(["scan", "--spec", str(spec), "--traffic", str(traffic), *extra])


def test_write_then_apply_baseline(spec_file: Path, write_traffic: Writer, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    old = write_traffic([{"method": "GET", "path": "/v1/admin", "status": 200, "headers": AUTH}])
    base = tmp_path / "baseline.json"
    assert _scan(spec_file, old, "--write-baseline", str(base)) == 0  # adopting never fails the build
    doc = json.loads(base.read_text(encoding="utf-8"))
    assert doc["baseline_version"] == 1 and doc["tool"]["name"] == "shadowapi-guard" and doc["tool"]["version"]
    assert base.read_text(encoding="utf-8").startswith('{\n  "baseline_version": 1,\n')  # indented, reviewable in diffs
    assert {(e["rule_id"], e["method"], e["path"]) for e in doc["findings"]} >= {("SAG001", "GET", "/admin")}
    capsys.readouterr()

    # Same findings: everything suppressed, exit 0.
    assert _scan(spec_file, old, "--baseline", str(base)) == 0
    out = capsys.readouterr().out
    assert "No findings." in out and f"Baseline: {base} (" in out and "0 no longer found" in out

    # A new shadow endpoint still fails; the accepted one stays suppressed.
    new = write_traffic(
        [
            {"method": "GET", "path": "/v1/admin", "status": 200, "headers": AUTH},
            {"method": "GET", "path": "/v1/debug", "status": 200, "headers": AUTH},
        ]
    )
    report = tmp_path / "r.json"
    assert _scan(spec_file, new, "--baseline", str(base), "--format", "json", "-o", str(report)) == 1
    r = json.loads(report.read_text(encoding="utf-8"))
    assert [(f["rule_id"], f["path"]) for f in r["findings"] if f["rule_id"] == "SAG001"] == [("SAG001", "/debug")]
    assert r["baseline"]["suppressed"] >= 1 and r["baseline"]["stale"] == 0
    assert sum(r["summary"].values()) == len(r["findings"])


def test_fixed_findings_are_counted_as_stale(spec_file: Path, write_traffic: Writer, tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    _scan(spec_file, write_traffic([{"method": "GET", "path": "/v1/admin", "status": 200, "headers": AUTH}]), "--write-baseline", str(base))
    report = tmp_path / "r.json"
    clean = write_traffic([{"method": "GET", "path": "/v1/items", "status": 200, "headers": AUTH}])
    _scan(spec_file, clean, "--baseline", str(base), "--format", "json", "-o", str(report))
    assert json.loads(report.read_text(encoding="utf-8"))["baseline"]["stale"] >= 1


def test_sarif_marks_baselined_results_as_suppressed(spec_file: Path, write_traffic: Writer, tmp_path: Path) -> None:
    t = write_traffic([{"method": "GET", "path": "/v1/admin", "status": 200, "headers": AUTH}])
    base, out = tmp_path / "b.json", tmp_path / "r.sarif"
    _scan(spec_file, t, "--write-baseline", str(base))
    _scan(spec_file, t, "--baseline", str(base), "--format", "sarif", "-o", str(out))
    results = json.loads(out.read_text(encoding="utf-8"))["runs"][0]["results"]
    assert results and all(r["suppressions"] == [{"kind": "external", "justification": "accepted in the baseline"}] for r in results)


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("not json", "baseline is not valid JSON"),
        ("[]", "not a shadowapi-guard baseline"),
        ('{"baseline_version": 2, "findings": []}', "not a shadowapi-guard baseline"),
        ('{"baseline_version": 1}', "has no 'findings' list"),
        ('{"baseline_version": 1, "findings": [{"fingerprint": "abc"}]}', "entry 0 has no valid 'fingerprint'"),
        ('{"baseline_version": 1, "findings": ["x"]}', "entry 0 has no valid 'fingerprint'"),
    ],
)
def test_invalid_baselines_are_input_errors(tmp_path: Path, content: str, message: str) -> None:
    p = tmp_path / "b.json"
    p.write_text(content)
    with pytest.raises(InputError, match=message):
        load_baseline(p)


def test_missing_baseline_exits_2(spec_file: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["scan", "--spec", str(spec_file), "--baseline", str(tmp_path / "nope.json")]) == 2
    assert "cannot read baseline file" in capsys.readouterr().err


def test_baseline_entries_are_deduplicated_and_sorted(spec_file: Path, write_traffic: Writer, tmp_path: Path) -> None:
    base = tmp_path / "b.json"
    t = write_traffic([{"method": "GET", "path": f"/v1/admin/{i}", "status": 200} for i in range(3)])
    _scan(spec_file, t, "--write-baseline", str(base))
    entries = json.loads(base.read_text(encoding="utf-8"))["findings"]
    keys = [(e["rule_id"], e["path"], e["method"], e["fingerprint"]) for e in entries]
    assert keys == sorted(keys) and len({e["fingerprint"] for e in entries}) == len(entries)
    assert load_baseline(base).fingerprints == {e["fingerprint"] for e in entries}
