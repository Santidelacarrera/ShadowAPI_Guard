"""Property-based tests (Hypothesis).

They state invariants that must hold for *every* input, not just the hand-picked
examples in the other test files:

* the parsers either return data or raise ``InputError``; any other exception
  is a bug (the CLI would report it as an internal error);
* path matching finds the documented template for any concrete instance of it;
* reports never contain credential values from the capture;
* the three report formats agree on the findings.

The number of examples per test comes from the Hypothesis profile selected with
``HYPOTHESIS_PROFILE`` (see ``tests/conftest.py``); the scheduled fuzz workflow
uses the ``fuzz`` profile.
"""

from __future__ import annotations

import contextlib
import json
import string
import tempfile
from pathlib import Path
from typing import Any

from hypothesis import HealthCheck, assume, given, settings
from hypothesis import strategies as st

from shadowapi_guard.cli import main
from shadowapi_guard.engine import analyze
from shadowapi_guard.errors import InputError
from shadowapi_guard.matching import PathMatcher, group_path
from shadowapi_guard.models import ApiSpec, Observation, Operation, Severity
from shadowapi_guard.parsers import load_spec, load_traffic
from shadowapi_guard.reporters import render_console, render_json, render_sarif

from .conftest import SPEC

# --- strategies --------------------------------------------------------------

json_scalars = st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=20)
json_values = st.recursive(
    json_scalars,
    lambda children: st.lists(children, max_size=5) | st.dictionaries(st.text(max_size=10), children, max_size=5),
    max_leaves=25,
)

SEGMENT_ALPHABET = string.ascii_letters + string.digits + "-_.~"
segments = st.text(alphabet=SEGMENT_ALPHABET, min_size=1, max_size=12).filter(lambda s: s not in {".", ".."})
METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]

# Values chosen so a leak is unambiguous: they cannot appear in a report by chance.
secrets = st.text(alphabet=string.ascii_letters + string.digits, min_size=16, max_size=32).map(lambda s: f"SECRET{s}")


# Hypothesis runs many examples per test, so pytest's per-test tmp_path is not usable here.
# Examples run one after another, so one scratch directory, overwritten each time, is enough.
_SCRATCH = Path(tempfile.mkdtemp(prefix="sag-prop-"))


def _write(content: str | bytes, suffix: str) -> Path:
    p = _SCRATCH / f"input{suffix}"
    if isinstance(content, bytes):
        p.write_bytes(content)
    else:
        p.write_text(content, encoding="utf-8")
    return p


def _spec_file() -> Path:
    p = _SCRATCH / "spec.yaml"
    p.write_text(SPEC, encoding="utf-8")
    return p


# --- parser robustness (fuzzing) ---------------------------------------------


@given(st.binary(max_size=2048))
def test_traffic_parser_only_raises_input_error_on_bytes(data: bytes) -> None:
    p = _write(data, ".json")
    try:
        obs = load_traffic(p)
    except InputError:
        return
    assert all(isinstance(o, Observation) for o in obs)


@given(json_values)
def test_traffic_parser_only_raises_input_error_on_json(value: Any) -> None:
    p = _write(json.dumps(value), ".json")
    try:
        obs = load_traffic(p)
    except InputError:
        return
    for o in obs:
        assert o.path.startswith("/")
        assert o.method == o.method.strip().upper() and o.method
        assert o.status is None or 100 <= o.status <= 599


@given(
    st.lists(st.dictionaries(st.sampled_from(["method", "path", "url", "status", "headers", "authenticated"]), json_values), max_size=10)
)
def test_traffic_parser_request_shaped_records(records: list[dict[str, Any]]) -> None:
    p = _write("\n".join(json.dumps(r) for r in records), ".ndjson")
    with contextlib.suppress(InputError):
        load_traffic(p)


@given(st.text(max_size=2048))
@settings(suppress_health_check=[HealthCheck.too_slow])
def test_spec_parser_only_raises_input_error_on_text(text: str) -> None:
    p = _write(text, ".yaml")
    try:
        spec = load_spec(p)
    except InputError:
        return
    assert all(op.path.startswith("/") for op in spec.operations)


@given(
    st.fixed_dictionaries(
        {"openapi": st.just("3.0.3")},
        optional={
            "paths": st.dictionaries(st.text(max_size=12).map(lambda s: "/" + s), json_values, max_size=5) | json_values,
            "security": json_values,
            "servers": json_values,
            "components": json_values,
            "info": json_values,
            "host": json_values,
            "basePath": json_values,
            "schemes": json_values,
        },
    )
)
def test_spec_parser_only_raises_input_error_on_openapi_shaped_documents(doc: dict[str, Any]) -> None:
    p = _write(json.dumps(doc), ".json")
    try:
        spec = load_spec(p)
    except InputError:
        return
    # The engine must accept whatever the parser accepted.
    analyze(spec)


# --- path matching -------------------------------------------------------------


@given(st.lists(st.lists(segments | st.just("{p}"), min_size=1, max_size=5), min_size=1, max_size=8), st.data())
def test_every_instance_of_a_template_matches_some_equally_specific_template(templates: list[list[str]], data: st.DataObject) -> None:
    paths = sorted({"/" + "/".join(t) for t in templates})
    spec = ApiSpec(source="s", title="", version="", servers=[], operations=[Operation("GET", p, None, ()) for p in paths])
    matcher = PathMatcher(spec)
    template = data.draw(st.sampled_from(paths))
    concrete = "/".join(data.draw(segments) if seg == "{p}" else seg for seg in template.split("/"))
    found = matcher.match(concrete)
    assert found is not None
    # The winner is never less specific than the template we instantiated.
    literal = sum(1 for s in template.split("/") if s and s != "{p}")
    assert sum(1 for s in found.split("/") if s and s != "{p}") >= literal


@given(st.lists(segments, min_size=1, max_size=6), st.lists(segments, min_size=1, max_size=3))
def test_server_base_path_is_an_optional_prefix(path_segs: list[str], base_segs: list[str]) -> None:
    template = "/" + "/".join(path_segs)
    base = "/" + "/".join(base_segs)
    spec = ApiSpec(
        source="s", title="", version="", servers=[f"https://api.example.com{base}"], operations=[Operation("GET", template, None, ())]
    )
    matcher = PathMatcher(spec)
    assert matcher.match(template) == template
    assert matcher.match(base + template) == template


@given(st.lists(segments | st.integers(min_value=0).map(str) | st.uuids().map(str), max_size=8))
def test_group_path_is_idempotent_and_absolute(segs: list[str]) -> None:
    path = "/" + "/".join(segs)
    grouped = group_path(path)
    assert grouped.startswith("/")
    assert group_path(grouped) == grouped


# --- reports -------------------------------------------------------------------


@st.composite
def captures(draw: st.DrawFn) -> tuple[list[dict[str, Any]], set[str]]:
    used: set[str] = set()
    records = []
    for _ in range(draw(st.integers(min_value=0, max_value=12))):
        secret = draw(secrets)
        used.add(secret)
        path = draw(st.sampled_from(["/v1/items", "/v1/items/7", "/v1/status", "/v1/admin", "/items/special", "/other"]))
        rec: dict[str, Any] = {
            "method": draw(st.sampled_from(METHODS)),
            "status": draw(st.sampled_from([200, 201, 204, 401, 403, 404, 500])),
        }
        where = draw(st.sampled_from(["header", "query", "cookie", "none"]))
        if where == "header":
            rec["headers"] = {draw(st.sampled_from(["Authorization", "X-Api-Key", "X-Partner-Key"])): secret}
        elif where == "query":
            path += f"?{draw(st.sampled_from(['api_key', 'token', 'q']))}={secret}"
        elif where == "cookie":
            rec["headers"] = [{"name": "Cookie", "value": f"session={secret}"}]
        rec["path"] = path
        records.append(rec)
    return records, used


@given(captures())
def test_reports_never_contain_credential_values_and_formats_agree(capture: tuple[list[dict[str, Any]], set[str]]) -> None:
    records, used_secrets = capture
    spec = load_spec(_spec_file())
    traffic_path = _write(json.dumps(records), ".json")
    report = analyze(spec, load_traffic(traffic_path, credential_headers=["X-Partner-Key"]), str(traffic_path))

    console, as_json, sarif = render_console(report), render_json(report), render_sarif(report)
    for secret in used_secrets:
        assert secret not in console and secret not in as_json and secret not in sarif

    doc, sarif_doc = json.loads(as_json), json.loads(sarif)
    assert len(doc["findings"]) == len(report.findings) == len(sarif_doc["runs"][0]["results"])
    assert sum(doc["summary"].values()) == len(report.findings)
    severities = [int(f.severity) for f in report.findings]
    assert severities == sorted(severities, reverse=True)
    assert doc["traffic"]["requests"] == len(records)


@given(st.binary(max_size=512), st.sampled_from(["console", "json", "sarif"]), st.sampled_from(["info", "low", "medium", "high"]))
def test_cli_exit_code_is_always_0_1_or_2(traffic: bytes, fmt: str, fail_on: str) -> None:
    traffic_path = _write(traffic, ".json")
    out = traffic_path.with_name("report.out")
    code = main(
        ["scan", "--spec", str(_spec_file()), "--traffic", str(traffic_path), "--format", fmt, "--fail-on", fail_on, "-o", str(out)]
    )
    assert code in (0, 1, 2)
    if code != 2:
        assert out.exists()


@given(captures())
def test_raising_fail_on_never_increases_failures(capture: tuple[list[dict[str, Any]], set[str]]) -> None:
    records, _ = capture
    assume(records)
    spec = load_spec(_spec_file())
    report = analyze(spec, load_traffic(_write(json.dumps(records), ".json")))
    counts = [len(report.failing(s)) for s in sorted(Severity)]
    assert counts == sorted(counts, reverse=True)


@given(
    st.lists(st.lists(segments | st.just("{p}") | st.just("x{p}"), min_size=0, max_size=4), min_size=1, max_size=10),
    st.lists(st.lists(segments | st.just("x1") | st.just(""), min_size=0, max_size=5), min_size=1, max_size=10),
)
def test_indexed_matching_agrees_with_a_linear_scan(templates: list[list[str]], paths: list[list[str]]) -> None:
    # The matcher indexes templates by segment count and first segment for speed; it must
    # return exactly what trying every template in specificity order would return.
    spec_paths = sorted({"/" + "/".join(t) for t in templates})
    spec = ApiSpec(source="s", title="", version="", servers=[], operations=[Operation("GET", p, None, ()) for p in spec_paths])
    matcher = PathMatcher(spec)
    ordered = sorted((PathMatcher._compile(p) for p in spec_paths), key=lambda t: (-t.literal_segments, t.path))
    for segs in paths:
        concrete = "/" + "/".join(segs)
        norm = concrete.rstrip("/") or "/"
        expected = next((t.path for t in ordered if t.regex.match(norm)), None)
        assert matcher.match(concrete) == expected


@given(st.lists(st.dictionaries(st.sampled_from(["method", "path", "url", "status", "headers"]), json_values), min_size=1, max_size=8))
def test_streamed_ndjson_equals_whole_document_parsing(records: list[dict[str, Any]]) -> None:
    # NDJSON is streamed when its first line is a request object; the result (or the
    # error) must be the same as parsing the records as one JSON array.
    ndjson = _write("\n".join(json.dumps(r) for r in records), ".ndjson")
    array = _SCRATCH / "array.json"
    array.write_text(json.dumps(records), encoding="utf-8")

    def outcome(p: Path) -> object:
        try:
            return load_traffic(p)
        except InputError as exc:
            return type(exc)

    assert outcome(ndjson) == outcome(array)
