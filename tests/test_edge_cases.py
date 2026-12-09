"""Boundary and edge-case tests added after mutation testing showed they were missing.

Each test names the behaviour it pins; see ADR 0008 for how surviving mutants are triaged.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from shadowapi_guard.cli import main
from shadowapi_guard.engine import analyze
from shadowapi_guard.errors import InputError
from shadowapi_guard.matching import PathMatcher
from shadowapi_guard.models import ApiSpec, Operation, Severity
from shadowapi_guard.parsers import load_spec, load_traffic
from shadowapi_guard.parsers import traffic as traffic_module
from shadowapi_guard.reporters import render_console

Writer = Callable[[list[dict[str, Any]]], Path]


@pytest.mark.parametrize(("raw", "expected"), [(99, None), (100, 100), (599, 599), (600, None), ("204", 204), (True, None), (0, None)])
def test_status_range_boundaries(write_traffic: Writer, raw: object, expected: int | None) -> None:
    (obs,) = load_traffic(write_traffic([{"method": "GET", "path": "/a", "status": raw}]))
    assert obs.status == expected


def test_blank_credential_query_values_still_count(write_traffic: Writer) -> None:
    # `?token=` leaks the parameter name even when empty, and an empty value is still a credential slot.
    (obs,) = load_traffic(write_traffic([{"method": "GET", "path": "/a?token=&page=1"}]))
    assert obs.query_params == ("page", "token")


@pytest.mark.parametrize(
    ("headers", "has_credentials"),
    [
        ({"Authorization": ""}, False),
        ({"Authorization": None}, False),
        ({"Authorization": "Bearer x"}, True),
        ([{"name": "Cookie", "value": ""}], False),
        ([{"name": "Cookie", "value": "s=1"}], True),
        ([{"value": "orphan"}], False),
    ],
)
def test_empty_credential_headers_do_not_count(write_traffic: Writer, headers: object, has_credentials: bool) -> None:
    (obs,) = load_traffic(write_traffic([{"method": "GET", "path": "/a", "headers": headers}]))
    assert obs.has_credentials is has_credentials


def test_empty_path_is_rejected(write_traffic: Writer) -> None:
    with pytest.raises(InputError, match=r"request #1: missing 'path' or 'url'"):
        load_traffic(write_traffic([{"method": "GET", "path": ""}]))


def test_url_without_path_is_root(write_traffic: Writer) -> None:
    (obs,) = load_traffic(write_traffic([{"method": "GET", "url": "https://api.example.com"}]))
    assert obs.path == "/"


def test_requests_wrapper_and_single_object_formats(tmp_path: Path) -> None:
    wrapped = tmp_path / "w.json"
    wrapped.write_text(json.dumps({"requests": [{"method": "GET", "path": "/a"}, {"method": "POST", "path": "/b"}]}))
    assert [(o.method, o.path, o.index) for o in load_traffic(wrapped)] == [("GET", "/a", 0), ("POST", "/b", 1)]
    single = tmp_path / "s.json"
    single.write_text(json.dumps({"method": "delete", "path": "/c"}))
    assert [(o.method, o.path) for o in load_traffic(single)] == [("DELETE", "/c")]


def test_ndjson_errors_name_the_line(tmp_path: Path) -> None:
    p = tmp_path / "t.ndjson"
    p.write_text('{"method": "GET", "path": "/a"}\n{broken\n')
    with pytest.raises(InputError, match=r"t\.ndjson:2: invalid JSON"):
        load_traffic(p)


def test_har_entry_without_response_or_headers(tmp_path: Path) -> None:
    p = tmp_path / "t.har"
    p.write_text(json.dumps({"log": {"entries": [{"request": {"method": "GET", "url": "https://x/a"}, "response": "n/a"}]}}))
    (obs,) = load_traffic(p)
    assert (obs.path, obs.status, obs.has_credentials) == ("/a", None, False)


def test_traffic_size_limit_is_inclusive(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    p = tmp_path / "t.json"
    p.write_text("[]")
    monkeypatch.setattr(traffic_module, "MAX_TRAFFIC_BYTES", 2)
    assert load_traffic(p) == []
    monkeypatch.setattr(traffic_module, "MAX_TRAFFIC_BYTES", 1)
    with pytest.raises(InputError, match=r"traffic file is 2 bytes, above the 1 byte limit"):
        load_traffic(p)


def test_non_string_operation_id_is_dropped(tmp_path: Path) -> None:
    p = tmp_path / "s.yaml"
    p.write_text("openapi: 3.0.0\npaths: {/a: {get: {operationId: 42}}}\n")
    assert load_spec(p).operations[0].operation_id is None


def test_missing_info_falls_back_to_the_file_name(tmp_path: Path) -> None:
    p = tmp_path / "s.yaml"
    p.write_text("openapi: 3.0.0\npaths: {}\n")
    spec = load_spec(p)
    assert (spec.title, spec.version) == ("", "")
    assert render_console(analyze(spec)).splitlines()[0] == f"ShadowAPI Guard - {p}"


def test_invalid_operation_security_names_the_operation(tmp_path: Path) -> None:
    p = tmp_path / "s.yaml"
    p.write_text("openapi: 3.0.0\npaths: {/a: {post: {security: oops}}}\n")
    with pytest.raises(InputError, match=r"POST /a security: expected a list"):
        load_spec(p)


def test_one_bad_path_item_does_not_hide_the_following_ones(tmp_path: Path) -> None:
    p = tmp_path / "s.yaml"
    p.write_text("openapi: 3.0.0\npaths: {/a: 7, /b: {get: {}, x-note: 1}, /c: {get: {}}}\n")
    assert [o.path for o in load_spec(p).operations] == ["/b", "/c"]


def test_longest_server_base_path_is_stripped_first() -> None:
    spec = ApiSpec(
        source="s",
        title="",
        version="",
        servers=["https://x.example/api", "https://x.example/api/v1"],
        operations=[Operation("GET", "/items", None, ())],
    )
    matcher = PathMatcher(spec)
    assert matcher.strip_prefix("/api/v1/items") == "/items"
    assert matcher.strip_prefix("/api/other") == "/other"
    assert matcher.strip_prefix("/") == "/"


def test_fail_on_includes_the_threshold_itself(spec_file: Path, write_traffic: Writer) -> None:
    from .conftest import AUTH

    t = write_traffic([{"method": "DELETE", "path": "/v1/items/1", "status": 204, "headers": AUTH}])  # one MEDIUM finding
    report = analyze(load_spec(spec_file), load_traffic(t), disabled=["SAG006", "SAG003"])
    assert [f.severity for f in report.findings] == [Severity.MEDIUM]
    assert main(["scan", "--spec", str(spec_file), "--traffic", str(t), "--disable", "SAG006", "--fail-on", "medium"]) == 1


def test_unknown_rule_ids_are_listed(spec_file: Path) -> None:
    with pytest.raises(ValueError, match=r"unknown rule id\(s\): SAG998, SAG999"):
        analyze(load_spec(spec_file), disabled=["sag999", "SAG998"])


def test_internal_errors_exit_2_with_the_exception_type(
    monkeypatch: pytest.MonkeyPatch, spec_file: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def boom(*_: object, **__: object) -> None:
        raise KeyError("unexpected")

    monkeypatch.setattr("shadowapi_guard.cli.analyze", boom)
    assert main(["scan", "--spec", str(spec_file)]) == 2
    assert "internal error: KeyError: 'unexpected'" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("fields", "servers"),
    [
        ("host: api.example.com\nbasePath: /v2\nschemes: [http, https]\n", ["http://api.example.com/v2"]),
        ("host: api.example.com\n", ["https://api.example.com"]),
        ("basePath: /v2\n", ["https://localhost/v2"]),
        ("", []),
    ],
)
def test_swagger2_server_url_is_rebuilt(tmp_path: Path, fields: str, servers: list[str]) -> None:
    p = tmp_path / "s.yaml"
    p.write_text(f"swagger: '2.0'\n{fields}paths: {{}}\n")
    assert load_spec(p).servers == servers


def test_every_plain_http_server_is_reported(tmp_path: Path) -> None:
    p = tmp_path / "s.yaml"
    p.write_text(
        "openapi: 3.0.0\npaths: {}\n"
        "servers: [{url: 'http://a.example'}, {url: 'http://localhost:8080'}, {url: 'http://b.example/v1'}, {description: x}]\n"
    )
    found = [f for f in analyze(load_spec(p)).findings if f.rule_id == "SAG007"]
    assert [(f.method, f.path, f.evidence["url"]) for f in found] == [("*", "*", "http://a.example"), ("*", "*", "http://b.example/v1")]
    assert found[0].message == "Server http://a.example uses plain HTTP."


def test_security_scheme_fields_are_typed(tmp_path: Path) -> None:
    p = tmp_path / "s.yaml"
    p.write_text(
        "openapi: 3.0.0\npaths: {}\ncomponents: {securitySchemes: {"
        "b: {type: http, scheme: bearer}, k: {type: apiKey, in: header, name: X-K}, bad: {in: 3, name: [x], scheme: {}}, skip: 1}}\n"
    )
    schemes = load_spec(p).security_schemes
    assert set(schemes) == {"b", "k", "bad"}
    assert (schemes["b"].type, schemes["b"].scheme, schemes["b"].location) == ("http", "bearer", None)
    assert (schemes["k"].name, schemes["k"].location, schemes["k"].param_name) == ("k", "header", "X-K")
    assert (schemes["bad"].type, schemes["bad"].location, schemes["bad"].param_name, schemes["bad"].scheme) == ("", None, None, None)


def test_ndjson_is_streamed_without_the_document_size_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    p = tmp_path / "t.ndjson"
    p.write_text("\n".join(json.dumps({"method": "GET", "path": f"/a/{i}"}) for i in range(100)) + "\n")
    monkeypatch.setattr(traffic_module, "MAX_TRAFFIC_BYTES", 10)
    obs = load_traffic(p)
    assert [o.index for o in obs] == list(range(100)) and obs[-1].path == "/a/99"


def test_ndjson_lines_have_a_length_limit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    p = tmp_path / "t.ndjson"
    p.write_text(json.dumps({"method": "GET", "path": "/a"}) + "\n" + json.dumps({"method": "GET", "path": "/" + "b" * 200}) + "\n")
    monkeypatch.setattr(traffic_module, "MAX_NDJSON_LINE_BYTES", 100)
    with pytest.raises(InputError, match=r"t\.ndjson:2: line is longer than 100 characters"):
        load_traffic(p)


def test_documents_keep_the_size_limit_even_when_they_start_like_ndjson(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Pretty-printed object: the first line is `{`, so it is parsed as one document.
    p = tmp_path / "t.json"
    p.write_text(json.dumps({"requests": [{"method": "GET", "path": "/a"}]}, indent=2))
    monkeypatch.setattr(traffic_module, "MAX_TRAFFIC_BYTES", 10)
    with pytest.raises(InputError, match="limit for JSON documents"):
        load_traffic(p)


def test_leading_blank_lines_before_ndjson(tmp_path: Path) -> None:
    p = tmp_path / "t.ndjson"
    p.write_text('\n\n{"method": "GET", "path": "/a"}\n\n{"method": "POST", "path": "/b"}\n')
    assert [(o.method, o.index) for o in load_traffic(p)] == [("GET", 0), ("POST", 1)]
