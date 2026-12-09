from __future__ import annotations

import json
from pathlib import Path

import pytest

from shadowapi_guard.errors import InputError
from shadowapi_guard.parsers import load_spec, load_traffic


def test_openapi3_operations_and_security(spec_file: Path) -> None:
    spec = load_spec(spec_file)
    ops = {(o.method, o.path): o for o in spec.operations}
    assert set(ops) == {("GET", "/items"), ("POST", "/items"), ("GET", "/items/{id}"), ("GET", "/items/special"), ("GET", "/status")}
    assert not ops[("GET", "/items")].is_public  # inherits global bearer
    assert ops[("GET", "/status")].is_public  # explicit security: []
    assert ops[("GET", "/status")].security == (frozenset(),)
    assert spec.servers == ["https://api.example.com/v1"]
    assert spec.security_schemes["partnerKey"].param_name == "X-Partner-Key"
    assert ops[("GET", "/items")].line is not None and spec.paths_line is not None


def test_swagger2_is_supported(tmp_path: Path) -> None:
    p = tmp_path / "swagger.json"
    p.write_text(
        json.dumps(
            {
                "swagger": "2.0",
                "info": {"title": "t", "version": "1"},
                "host": "api.example.com",
                "basePath": "/api",
                "securityDefinitions": {"k": {"type": "apiKey", "in": "query", "name": "api_key"}},
                "paths": {"/a": {"get": {"security": [{"k": []}]}}},
            }
        )
    )
    spec = load_spec(p)
    assert spec.servers == ["https://api.example.com/api"]
    assert spec.security_schemes["k"].location == "query"
    assert not spec.operations[0].is_public


@pytest.mark.parametrize(
    "content, message",
    [
        ("key: [unclosed", "not valid"),
        ("- a list", "mapping"),
        ("info: {title: x}\npaths: {}", "missing 'openapi'"),
        ("openapi: 3.0.0\npaths: []", "'paths'"),
        ("openapi: 3.0.0\npaths: {items: {get: {}}}", "must start with '/'"),
    ],
)
def test_bad_specs_raise_input_error(tmp_path: Path, content: str, message: str) -> None:
    p = tmp_path / "bad.yaml"
    p.write_text(content)
    with pytest.raises(InputError, match=message):
        load_spec(p)


def test_missing_spec_file(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="cannot read"):
        load_spec(tmp_path / "absent.yaml")


def test_traffic_json_array_and_credentials(tmp_path: Path) -> None:
    p = tmp_path / "t.json"
    p.write_text(
        json.dumps(
            [
                {"method": "get", "url": "https://h.example/v1/items?b=1&a=2", "status": 200, "headers": {"Authorization": "Bearer x"}},
                {"method": "GET", "path": "/v1/items", "status_code": 200, "headers": {"X-Partner-Key": "k"}},
                {"method": "GET", "path": "/v1/items", "headers": {"Authorization": ""}},
                {"method": "GET", "path": "/v1/items", "authenticated": True},
            ]
        )
    )
    obs = load_traffic(p, credential_headers=["X-Partner-Key"])
    assert [o.method for o in obs] == ["GET"] * 4
    assert obs[0].path == "/v1/items" and obs[0].query_params == ("a", "b") and obs[0].has_credentials
    assert obs[1].status == 200 and obs[1].has_credentials
    assert not obs[2].has_credentials and obs[2].status is None  # empty header value is not a credential
    assert obs[3].has_credentials


def test_traffic_ndjson_and_har(tmp_path: Path) -> None:
    nd = tmp_path / "t.ndjson"
    nd.write_text('{"method": "GET", "path": "/a"}\n\n{"method": "POST", "path": "/b"}\n')
    assert [o.path for o in load_traffic(nd)] == ["/a", "/b"]

    har = tmp_path / "t.har"
    har.write_text(
        json.dumps(
            {
                "log": {
                    "entries": [
                        {
                            "request": {
                                "method": "GET",
                                "url": "https://x.example/a?token=1",
                                "headers": [{"name": "Cookie", "value": "s=1"}],
                            },
                            "response": {"status": 200},
                        },
                    ]
                }
            }
        )
    )
    (o,) = load_traffic(har)
    assert o.has_credentials and o.status == 200 and o.query_params == ("token",)


def test_query_api_key_counts_as_credentials(tmp_path: Path) -> None:
    p = tmp_path / "t.json"
    p.write_text(json.dumps([{"method": "GET", "path": "/a?api_key=1"}]))
    assert load_traffic(p, credential_query_params=["api_key"])[0].has_credentials
    assert not load_traffic(p)[0].has_credentials


@pytest.mark.parametrize(
    "content, message",
    [
        ('{"method": "GET", "path": "/a"}\nnot json', r"t\.json:2: invalid JSON"),
        ('[{"path": "/a"}]', "missing 'method'"),
        ('[{"method": "GET"}]', "missing 'path'"),
        ('[{"method": "GET", "path": "relative"}]', "must start with '/'"),
        ("[1]", "expected an object"),
        ('{"other": 1}', "expected a JSON array"),
        ('{"log": {"entries": [{}]}}', "no 'request'"),
    ],
)
def test_bad_traffic_raises_input_error(tmp_path: Path, content: str, message: str) -> None:
    p = tmp_path / "t.json"
    p.write_text(content)
    with pytest.raises(InputError, match=message):
        load_traffic(p)


def test_empty_traffic_is_valid(tmp_path: Path) -> None:
    p = tmp_path / "t.json"
    p.write_text("  \n")
    assert load_traffic(p) == []


def test_tab_indented_json_spec(tmp_path: Path) -> None:
    p = tmp_path / "spec.json"
    p.write_text('{\n\t"openapi": "3.0.0",\n\t"paths": {"/a": {"get": {}}}\n}')
    assert [o.path for o in load_spec(p).operations] == ["/a"]


def test_ref_path_items_are_documented_but_opaque(tmp_path: Path) -> None:
    p = tmp_path / "s.yaml"
    p.write_text("openapi: 3.0.0\npaths:\n  /x: {$ref: 'other.yaml#/x'}\n")
    spec = load_spec(p)
    assert spec.operations == [] and spec.opaque_paths == ["/x"]


@pytest.mark.parametrize("name, content", [("s.yaml", "[" * 5000), ("s.json", "{" * 5000)])
def test_deeply_nested_spec_is_input_error(tmp_path: Path, name: str, content: str) -> None:
    p = tmp_path / name
    p.write_text(content)
    with pytest.raises(InputError):
        load_spec(p)


@pytest.mark.parametrize("content", ["[" * 100000, '{"method": "GET", "path": "/a"}\n' + "[" * 100000])
def test_deeply_nested_traffic_is_input_error(tmp_path: Path, content: str) -> None:
    p = tmp_path / "t.json"
    p.write_text(content)
    with pytest.raises(InputError):
        load_traffic(p)


def test_status_variants_and_bad_url(tmp_path: Path) -> None:
    p = tmp_path / "t.json"
    p.write_text(
        json.dumps(
            [
                {"method": "GET", "path": "/a", "status": "200"},
                {"method": "GET", "path": "/a", "status": 0},
                {"method": "GET", "path": "/a", "status": True},
            ]
        )
    )
    assert [o.status for o in load_traffic(p)] == [200, None, None]
    p.write_text(json.dumps([{"method": "GET", "url": "http://[bad/x"}]))
    with pytest.raises(InputError, match="invalid URL"):
        load_traffic(p)


REF_SPEC = """
openapi: 3.1.0
info: {title: t, version: '1'}
security: [{bearer: []}]
paths:
  /users/{id}:
    $ref: '#/components/pathItems/User'
  /me:
    $ref: '#/paths/~1users~1%7Bid%7D'
    summary: sibling keys are kept
  /alias:
    $ref: '#/components/pathItems/Alias'
  /remote:
    $ref: 'other.yaml#/paths/x'
components:
  pathItems:
    User:
      get: {operationId: getUser}
      delete: {security: []}
    Alias: {$ref: '#/components/pathItems/User'}
  securitySchemes:
    bearer: {type: http, scheme: bearer}
"""


def test_local_ref_path_items_are_resolved(tmp_path: Path) -> None:
    p = tmp_path / "s.yaml"
    p.write_text(REF_SPEC)
    spec = load_spec(p)
    ops = {(o.method, o.path): o for o in spec.operations}
    assert set(ops) == {(m, path) for path in ("/users/{id}", "/me", "/alias") for m in ("GET", "DELETE")}
    assert ops[("GET", "/users/{id}")].operation_id == "getUser" and not ops[("GET", "/users/{id}")].is_public
    assert ops[("DELETE", "/alias")].is_public
    assert spec.opaque_paths == ["/remote"]
    # Reported at the path key that holds the reference.
    assert ops[("GET", "/me")].line == REF_SPEC.splitlines().index("  /me:") + 1


@pytest.mark.parametrize(
    ("components", "message"),
    [
        ("{pathItems: {A: {$ref: '#/components/pathItems/A'}}}", "loops"),
        ("{pathItems: {}}", "target not found"),
        ("{pathItems: {A: 3}}", "does not point to a path item"),
        ("{pathItems: {A: {$ref: 7}}}", "must be a string"),
    ],
)
def test_broken_local_refs_are_input_errors(tmp_path: Path, components: str, message: str) -> None:
    p = tmp_path / "s.yaml"
    p.write_text(f"openapi: 3.1.0\npaths:\n  /a: {{$ref: '#/components/pathItems/A'}}\ncomponents: {components}\n")
    with pytest.raises(InputError, match=message):
        load_spec(p)


def test_unsupported_fragment_is_an_input_error(tmp_path: Path) -> None:
    p = tmp_path / "s.yaml"
    p.write_text("openapi: 3.1.0\npaths:\n  /a: {$ref: '#anchor'}\n")
    with pytest.raises(InputError, match="unsupported"):
        load_spec(p)


def test_resolved_refs_take_part_in_matching(tmp_path: Path) -> None:
    from shadowapi_guard.engine import analyze

    p = tmp_path / "s.yaml"
    p.write_text(REF_SPEC)
    t = tmp_path / "t.json"
    t.write_text(json.dumps([{"method": "PUT", "path": "/users/7", "status": 200, "headers": {"Authorization": "x"}}]))
    report = analyze(load_spec(p), load_traffic(t))
    assert [(f.rule_id, f.method, f.path) for f in report.findings if f.rule_id == "SAG002"] == [("SAG002", "PUT", "/users/{id}")]
