"""Golden-file tests: the full report for the bundled examples, byte for byte.

The JSON and SARIF formats are consumed by machines (CI gates, code scanning), so
any change to them must be deliberate. Regenerate after an intended change with:

    UPDATE_GOLDEN=1 pytest tests/test_golden.py

and review the diff of ``tests/golden/`` like any other code change.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

from shadowapi_guard.cli import main

from .conftest import REPO

# Reports print input paths as given; on Windows those use backslashes, so the files would differ.
pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="golden files use POSIX paths")

GOLDEN = Path(__file__).parent / "golden"
CASES = {
    "findings": ["--traffic", "examples/traffic.json"],
    "clean": ["--traffic", "examples/clean-traffic.json"],
    "static": [],
}


@pytest.mark.parametrize("fmt", ["console", "json", "markdown", "sarif"])
@pytest.mark.parametrize("case", sorted(CASES))
def test_report_matches_golden_file(case: str, fmt: str, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    # Paths in reports are relative to the working directory, as in a CI checkout.
    monkeypatch.chdir(REPO)
    out = tmp_path / "report"
    code = main(["scan", "--no-config", "--spec", "examples/openapi.yaml", *CASES[case], "--format", fmt, "-o", str(out)])
    actual = out.read_text(encoding="utf-8")
    golden = GOLDEN / f"{case}.{fmt}.txt"
    if os.environ.get("UPDATE_GOLDEN"):
        golden.parent.mkdir(exist_ok=True)
        golden.write_text(f"exit={code}\n{actual}", encoding="utf-8", newline="\n")
    assert f"exit={code}\n{actual}" == golden.read_text(encoding="utf-8")


def test_rules_listing_matches_golden_file(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["rules"]) == 0
    actual = capsys.readouterr().out
    golden = GOLDEN / "rules.txt"
    if os.environ.get("UPDATE_GOLDEN"):
        golden.write_text(actual, encoding="utf-8", newline="\n")
    assert actual == golden.read_text(encoding="utf-8")
