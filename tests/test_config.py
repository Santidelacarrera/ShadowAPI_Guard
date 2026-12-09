"""Config file, its merge with flags, and the options it carries (ADR 0012)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from shadowapi_guard.cli import main
from shadowapi_guard.config import Settings, load_config, parse_severity_overrides
from shadowapi_guard.errors import InputError
from shadowapi_guard.models import Severity

from .conftest import AUTH

Writer = Callable[[list[dict[str, Any]]], Path]


def _json_report(argv: list[str], tmp_path: Path) -> tuple[int, dict[str, Any]]:
    out = tmp_path / "report.json"
    code = main([*argv, "--format", "json", "-o", str(out)])
    return code, json.loads(out.read_text(encoding="utf-8"))


def test_full_config_is_parsed(tmp_path: Path) -> None:
    p = tmp_path / ".shadowapi-guard.yml"
    p.write_text(
        "fail_on: medium\nbaseline: base/b.json\ndisable: [SAG006]\nseverity: {sag007: info}\n"
        "credential_headers: X-Session\ncredential_query_params: [sig]\nignore_paths: ['/health']\n"
    )
    s = load_config(p)
    assert s == Settings(
        fail_on=Severity.MEDIUM,
        baseline=tmp_path / "base" / "b.json",
        disable=("SAG006",),
        severity={"SAG007": Severity.INFO},
        credential_headers=("X-Session",),
        credential_query_params=("sig",),
        ignore_paths=("/health",),
        source=str(p),
    )


@pytest.mark.parametrize(
    ("content", "message"),
    [
        ("fail_on: [x]", "'fail_on': expected one of"),
        ("fail_on: urgent", "unknown severity 'urgent'"),
        ("failon: high", r"unknown config key\(s\): failon"),
        ("- a\n- b", "must be a mapping"),
        ("disable: [1]", "'disable' must be a list of non-empty strings"),
        ("ignore_paths: ['']", "'ignore_paths' must be a list of non-empty strings"),
        ("severity: [SAG001]", "'severity' must map rule ids to levels"),
        ("severity: {SAG001: severe}", "unknown severity 'severe'"),
        ("baseline: 3", "'baseline' must be a file path"),
        ("a: [", "config is not valid YAML"),
    ],
)
def test_invalid_config_is_an_input_error(tmp_path: Path, content: str, message: str) -> None:
    p = tmp_path / "c.yml"
    p.write_text(content)
    with pytest.raises(InputError, match=message):
        load_config(p)


def test_empty_config_is_the_default(tmp_path: Path) -> None:
    p = tmp_path / "c.yml"
    p.write_text("# nothing yet\n")
    assert load_config(p) == Settings(source=str(p))


@pytest.mark.parametrize("item", ["SAG001", "=high", "SAG001=", "SAG001=extreme"])
def test_bad_severity_overrides(item: str) -> None:
    with pytest.raises(InputError):
        parse_severity_overrides([item], "--severity")


def test_config_is_discovered_in_the_working_directory_and_flags_win(
    spec_file: Path, write_traffic: Writer, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    t = write_traffic([{"method": "DELETE", "path": "/v1/items/1", "status": 204, "headers": AUTH}])  # one MEDIUM SAG002
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".shadowapi-guard.yml").write_text("fail_on: high\ndisable: [SAG006]\n")
    argv = ["scan", "--spec", str(spec_file), "--traffic", str(t)]
    assert main(argv) == 0  # fail_on high from the file
    assert main([*argv, "--fail-on", "medium"]) == 1  # the flag wins
    assert main([*argv, "--no-config"]) == 1  # default low; SAG006 info is back but does not fail
    _code, doc = _json_report([*argv, "--no-config"], tmp_path)
    assert "SAG006" in doc["rules_run"]


def test_explicit_config_path_and_missing_file(spec_file: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    cfg = tmp_path / "ci.yml"
    cfg.write_text("severity: {SAG003: high}\n")
    code, doc = _json_report(["scan", "--spec", str(spec_file), "--config", str(cfg)], tmp_path)
    assert code == 1 and {f["severity"] for f in doc["findings"] if f["rule_id"] == "SAG003"} == {"high"}
    assert main(["scan", "--spec", str(spec_file), "--config", str(tmp_path / "nope.yml")]) == 2
    assert "cannot read config file" in capsys.readouterr().err


def test_config_and_no_config_are_exclusive(spec_file: Path) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--spec", str(spec_file), "--config", "x.yml", "--no-config"])
    assert exc.value.code == 2


def test_baseline_path_in_config_is_relative_to_the_config_file(spec_file: Path, write_traffic: Writer, tmp_path: Path) -> None:
    t = write_traffic([{"method": "GET", "path": "/v1/admin", "status": 200, "headers": AUTH}])
    sub = tmp_path / "conf"
    sub.mkdir()
    main(["scan", "--spec", str(spec_file), "--traffic", str(t), "--write-baseline", str(sub / "b.json")])
    (sub / "c.yml").write_text("baseline: b.json\n")
    code, doc = _json_report(["scan", "--spec", str(spec_file), "--traffic", str(t), "--config", str(sub / "c.yml")], tmp_path)
    assert code == 0 and doc["baseline"]["suppressed"] >= 1


def test_severity_override_changes_findings_and_exit_code(spec_file: Path, tmp_path: Path) -> None:
    argv = ["scan", "--spec", str(spec_file)]  # static only: one SAG003 info for /status
    assert main(argv) == 0
    code, doc = _json_report([*argv, "--severity", "sag003=high"], tmp_path)
    assert code == 1 and doc["summary"]["high"] == 1 and doc["findings"][0]["severity"] == "high"
    assert main([*argv, "--severity", "SAG999=low"]) == 2


def test_ignore_path_drops_matching_findings_and_counts_them(spec_file: Path, write_traffic: Writer, tmp_path: Path) -> None:
    t = write_traffic(
        [
            {"method": "GET", "path": "/v1/internal/debug/1", "status": 200, "headers": AUTH},
            {"method": "GET", "path": "/v1/admin", "status": 200, "headers": AUTH},
        ]
    )
    argv = ["scan", "--spec", str(spec_file), "--traffic", str(t), "--ignore-path", "/internal/*"]
    _code, doc = _json_report(argv, tmp_path)
    paths = {f["path"] for f in doc["findings"] if f["rule_id"] == "SAG001"}
    assert paths == {"/admin"} and doc["ignored"] == 1


def test_ignore_path_never_drops_spec_wide_findings(tmp_path: Path) -> None:
    spec = tmp_path / "s.yaml"
    spec.write_text("openapi: 3.0.0\nservers: [{url: 'http://a.example'}]\npaths: {}\n")
    _code, doc = _json_report(["scan", "--spec", str(spec), "--ignore-path", "*"], tmp_path)
    assert [f["rule_id"] for f in doc["findings"]] == ["SAG007"] and doc["ignored"] == 0


def test_custom_credential_header_and_query_param(spec_file: Path, write_traffic: Writer, tmp_path: Path) -> None:
    t = write_traffic(
        [
            {"method": "GET", "path": "/v1/items", "status": 200, "headers": {"X-Session-Token": "s"}},
            {"method": "GET", "path": "/v1/items/1?sig=abc", "status": 200},
        ]
    )
    base = ["scan", "--spec", str(spec_file), "--traffic", str(t)]
    _, without = _json_report(base, tmp_path)
    assert {f["path"] for f in without["findings"] if f["rule_id"] == "SAG004"} == {"/items", "/items/{id}"}
    _, with_flags = _json_report([*base, "--credential-header", "x-session-token", "--credential-query-param", "sig"], tmp_path)
    assert not [f for f in with_flags["findings"] if f["rule_id"] == "SAG004"]


def test_markdown_escapes_table_cells(tmp_path: Path) -> None:
    from shadowapi_guard.engine import analyze
    from shadowapi_guard.parsers import load_spec
    from shadowapi_guard.reporters import render_markdown

    spec = tmp_path / "s.yaml"
    spec.write_text("openapi: 3.0.0\ninfo: {title: 'A|B', version: '1'}\npaths: {'/a|b': {get: {}}}\n")
    md = render_markdown(analyze(load_spec(spec)))
    assert "## ShadowAPI Guard: A\\|B 1" in md
    assert "`GET /a\\|b`" in md and "GET /a\\|b has no authentication" in md


def test_markdown_truncates_long_tables(spec_file: Path, write_traffic: Writer, tmp_path: Path) -> None:
    t = write_traffic([{"method": "GET", "path": f"/v1/x{i}", "status": 200, "headers": AUTH} for i in range(105)])
    out = tmp_path / "r.md"
    main(["scan", "--spec", str(spec_file), "--traffic", str(t), "--format", "markdown", "-o", str(out)])
    text = out.read_text(encoding="utf-8")
    assert text.count("| high | SAG001") == 100
    assert "11 more finding(s) not shown" in text  # 5 shadow + 6 info


def test_markdown_notes_baseline_ignored_and_skipped(spec_file: Path, write_traffic: Writer, tmp_path: Path) -> None:
    t = write_traffic([{"method": "GET", "path": "/v1/admin", "status": 200, "headers": AUTH}])
    base = tmp_path / "b.json"
    main(["scan", "--spec", str(spec_file), "--traffic", str(t), "--write-baseline", str(base)])
    out = tmp_path / "r.md"
    argv = ["scan", "--spec", str(spec_file), "--baseline", str(base), "--ignore-path", "/status", "--format", "markdown", "-o", str(out)]
    assert main(argv) == 0
    text = out.read_text(encoding="utf-8")
    assert ", no traffic (static checks only)." in text and "No findings." in text
    assert "- 0 finding(s) suppressed by the baseline, " in text and "baseline entry(ies) no longer found." in text
    assert "- 1 finding(s) ignored by path pattern." in text
    assert "- Skipped without traffic: SAG001, SAG002, SAG004, SAG006." in text
    assert "**0 high · 0 medium · 0 low · 0 info**" in text
