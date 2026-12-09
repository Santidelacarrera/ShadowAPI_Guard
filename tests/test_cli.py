"""End-to-end tests of the command-line contract: exit codes and output formats."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from shadowapi_guard import __version__
from shadowapi_guard.cli import main

from .conftest import AUTH, EXAMPLES

Writer = Callable[[list[dict[str, Any]]], Path]


def test_clean_run_exits_0(spec_file: Path, write_traffic: Writer, capsys: pytest.CaptureFixture[str]) -> None:
    t = write_traffic(
        [
            {"method": "GET", "path": "/v1/items", "status": 200, "headers": AUTH},
            {"method": "POST", "path": "/v1/items", "status": 201, "headers": AUTH},
            {"method": "GET", "path": "/v1/items/1", "status": 200, "headers": AUTH},
            {"method": "GET", "path": "/v1/items/special", "status": 200, "headers": AUTH},
            {"method": "GET", "path": "/v1/status", "status": 200},
        ]
    )
    assert main(["scan", "--spec", str(spec_file), "--traffic", str(t)]) == 0
    out = capsys.readouterr().out
    assert "Summary: 0 high, 0 medium, 0 low, 1 info" in out


def test_findings_exit_1(spec_file: Path, write_traffic: Writer, capsys: pytest.CaptureFixture[str]) -> None:
    t = write_traffic([{"method": "GET", "path": "/v1/admin", "status": 200}])
    assert main(["scan", "--spec", str(spec_file), "--traffic", str(t)]) == 1
    assert "SAG001 shadow-endpoint" in capsys.readouterr().out


def test_fail_on_threshold(spec_file: Path, write_traffic: Writer) -> None:
    t = write_traffic([{"method": "DELETE", "path": "/v1/items/1", "status": 204, "headers": AUTH}])  # MEDIUM only
    base = ["scan", "--spec", str(spec_file), "--traffic", str(t), "--disable", "SAG006"]
    assert main(base) == 1
    assert main([*base, "--fail-on", "high"]) == 0


@pytest.mark.parametrize(
    "argv",
    [
        ["scan", "--spec", "does-not-exist.yaml"],
        ["scan"],  # missing --spec: argparse usage error
        ["scan", "--spec", "{spec}", "--format", "xml"],
        ["scan", "--spec", "{spec}", "--disable", "SAG999"],
        ["scan", "--spec", "{spec}", "--traffic", "{bad}"],
    ],
)
def test_input_errors_exit_2(argv: list[str], spec_file: Path, tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('[{"path": "/x"}]')
    argv = [a.replace("{spec}", str(spec_file)).replace("{bad}", str(bad)) for a in argv]
    try:
        code = main(argv)
    except SystemExit as exc:  # argparse exits directly on usage errors
        code = int(exc.code or 0)
    assert code == 2


def test_json_report(spec_file: Path, write_traffic: Writer, tmp_path: Path) -> None:
    t = write_traffic([{"method": "GET", "path": "/v1/hidden", "status": 200, "headers": AUTH}])
    out = tmp_path / "report.json"
    assert main(["scan", "--spec", str(spec_file), "--traffic", str(t), "--format", "json", "-o", str(out)]) == 1
    doc = json.loads(out.read_text(encoding="utf-8"))
    assert doc["schema_version"] == 1 and doc["tool"] == {"name": "shadowapi-guard", "version": __version__}
    assert doc["traffic"]["requests"] == 1
    first = doc["findings"][0]
    assert first["rule_id"] == "SAG001" and first["severity"] == "high" and first["path"] == "/hidden"
    assert set(first) == {"rule_id", "rule", "severity", "method", "path", "message", "location", "evidence"}
    assert doc["summary"]["high"] == 1


def test_sarif_report_structure(spec_file: Path, write_traffic: Writer, capsys: pytest.CaptureFixture[str]) -> None:
    t = write_traffic([{"method": "GET", "path": "/v1/items/5", "status": 200}])  # SAG004
    assert main(["scan", "--spec", str(spec_file), "--traffic", str(t), "--format", "sarif"]) == 1
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    assert rule_ids == [f"SAG00{i}" for i in range(1, 8)]
    result = next(r for r in run["results"] if r["ruleId"] == "SAG004")
    assert result["level"] == "error"
    assert run["tool"]["driver"]["rules"][result["ruleIndex"]]["id"] == "SAG004"
    loc = result["locations"][0]["physicalLocation"]
    assert loc["artifactLocation"]["uri"].endswith("openapi.yaml") and loc["region"]["startLine"] > 1
    assert result["partialFingerprints"]["shadowapiGuard/v1"]


def test_secrets_never_reach_reports(spec_file: Path, write_traffic: Writer, capsys: pytest.CaptureFixture[str]) -> None:
    t = write_traffic(
        [{"method": "GET", "path": "/v1/hidden?token=SUPERSECRET", "status": 200, "headers": {"Authorization": "Bearer SUPERSECRET"}}]
    )
    for fmt in ("console", "json", "sarif"):
        main(["scan", "--spec", str(spec_file), "--traffic", str(t), "--format", fmt])
        assert "SUPERSECRET" not in capsys.readouterr().out


def test_rules_command(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    assert capsys.readouterr().out.count("SAG0") == 7


def test_bundled_examples(capsys: pytest.CaptureFixture[str]) -> None:
    spec = str(EXAMPLES / "openapi.yaml")
    assert main(["scan", "--spec", spec, "--traffic", str(EXAMPLES / "traffic.json")]) == 1
    out = capsys.readouterr().out
    for rule in ("SAG001", "SAG002", "SAG004", "SAG005"):
        assert rule in out
    assert main(["scan", "--spec", spec, "--traffic", str(EXAMPLES / "clean-traffic.json")]) == 0


def test_module_entry_point_and_version() -> None:
    proc = subprocess.run([sys.executable, "-m", "shadowapi_guard", "--version"], capture_output=True, text=True, check=False)
    assert proc.returncode == 0 and proc.stdout.strip() == f"shadowapi-guard {__version__}"


def test_unexpected_crash_exits_2(spec_file: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    def boom(*_: object, **__: object) -> None:
        raise RuntimeError("boom")

    monkeypatch.setattr("shadowapi_guard.cli.analyze", boom)
    assert main(["scan", "--spec", str(spec_file)]) == 2
    assert "internal error" in capsys.readouterr().err


def test_broken_pipe_keeps_exit_code() -> None:
    proc = subprocess.Popen(  # noqa: S603 - fixed argv, no user input
        [
            sys.executable,
            "-m",
            "shadowapi_guard",
            "scan",
            "--spec",
            str(EXAMPLES / "openapi.yaml"),
            "--traffic",
            str(EXAMPLES / "traffic.json"),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None
    proc.stdout.close()  # reader goes away before the report is written
    _, err = proc.communicate()
    assert proc.returncode == 1 and b"Traceback" not in err


def test_api_key_names_declared_in_the_spec_count_as_credentials(
    spec_file: Path, write_traffic: Writer, capsys: pytest.CaptureFixture[str]
) -> None:
    # conftest's spec declares `partnerKey: {type: apiKey, in: header, name: X-Partner-Key}`.
    t = write_traffic([{"method": "GET", "path": "/v1/items", "status": 200, "headers": {"X-Partner-Key": "k"}}])
    assert main(["scan", "--spec", str(spec_file), "--traffic", str(t), "--format", "json", "--disable", "SAG006"]) == 0
    assert json.loads(capsys.readouterr().out)["findings"][0]["rule_id"] == "SAG003"  # only the public /status info


def test_api_key_query_names_declared_in_the_spec_count_as_credentials(tmp_path: Path, write_traffic: Writer) -> None:
    spec = tmp_path / "s.yaml"
    spec.write_text(
        "openapi: 3.0.0\ninfo: {title: t, version: '1'}\nsecurity: [{k: []}]\npaths: {/a: {get: {}}}\n"
        "components: {securitySchemes: {k: {type: apiKey, in: query, name: key}, h: {type: apiKey, in: header, name: X-Key}}}\n"
    )
    t = write_traffic([{"method": "GET", "path": "/a?key=1", "status": 200}])
    out = tmp_path / "r.json"
    main(["scan", "--spec", str(spec), "--traffic", str(t), "--format", "json", "-o", str(out)])
    assert "SAG004" not in {f["rule_id"] for f in json.loads(out.read_text(encoding="utf-8"))["findings"]}


def test_unwritable_output_exits_2(spec_file: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    target = tmp_path / "missing-dir" / "report.json"
    assert main(["scan", "--spec", str(spec_file), "-o", str(target)]) == 2
    assert f"cannot write report to {target}: No such file or directory" in capsys.readouterr().err


def test_non_utf8_console_does_not_fail_the_scan(tmp_path: Path) -> None:
    # A legacy Windows code page or an ASCII-only pipe cannot encode every spec title.
    spec = tmp_path / "s.yaml"
    spec.write_text('openapi: 3.0.3\ninfo: {title: "Café ✓ API", version: "1"}\npaths: {}\n', encoding="utf-8")
    proc = subprocess.run(  # noqa: S603 - fixed argv, no user input
        [sys.executable, "-m", "shadowapi_guard", "scan", "--spec", str(spec), "--format", "markdown"],
        capture_output=True,
        env={**os.environ, "PYTHONIOENCODING": "ascii"},
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert b"Caf\\xe9 \\u2713 API" in proc.stdout
