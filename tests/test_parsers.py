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
        ('{"method": "GET"}\nnot json', "invalid JSON"),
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
