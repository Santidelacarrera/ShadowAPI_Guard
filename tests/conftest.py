from __future__ import annotations

import json
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from hypothesis import HealthCheck, settings

# Hypothesis profiles: `default` keeps the local run fast, `ci` is used on every
# push, `fuzz` by the scheduled fuzzing workflow. Select with HYPOTHESIS_PROFILE.
settings.register_profile("default", max_examples=100, deadline=None)
settings.register_profile("ci", max_examples=300, deadline=None, print_blob=True)
settings.register_profile("fuzz", max_examples=5_000, deadline=None, print_blob=True, suppress_health_check=[HealthCheck.too_slow])
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))

REPO = Path(__file__).resolve().parent.parent
EXAMPLES = REPO / "examples"

SPEC = """
openapi: 3.0.3
info: {title: Test API, version: "1"}
servers: [{url: "https://api.example.com/v1"}]
security: [{bearer: []}]
paths:
  /items:
    get: {responses: {"200": {description: ok}}}
    post: {responses: {"201": {description: ok}}}
  /items/{id}:
    get: {responses: {"200": {description: ok}}}
  /items/special:
    get: {responses: {"200": {description: ok}}}
  /status:
    get:
      security: []
      responses: {"200": {description: ok}}
components:
  securitySchemes:
    bearer: {type: http, scheme: bearer}
    partnerKey: {type: apiKey, in: header, name: X-Partner-Key}
"""


@pytest.fixture
def spec_file(tmp_path: Path) -> Path:
    p = tmp_path / "openapi.yaml"
    p.write_text(SPEC)
    return p


@pytest.fixture
def write_traffic(tmp_path: Path) -> Callable[[list[dict[str, Any]]], Path]:
    def _write(records: list[dict[str, Any]]) -> Path:
        p = tmp_path / "traffic.json"
        p.write_text(json.dumps(records))
        return p

    return _write


AUTH = {"Authorization": "Bearer x"}


@pytest.fixture(autouse=True)
def _isolated_cwd(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    # The CLI reads `.shadowapi-guard.yml` from the working directory; run every test in an
    # empty one so a config file in the checkout cannot change results.
    monkeypatch.chdir(tmp_path_factory.mktemp("cwd"))
