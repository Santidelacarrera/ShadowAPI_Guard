from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from shadowapi_guard.engine import Report, analyze
from shadowapi_guard.models import Severity
from shadowapi_guard.parsers import load_spec, load_traffic

from .conftest import AUTH


def run(spec_file: Path, traffic: Path | None = None, **kw: Any) -> Report:
    spec = load_spec(spec_file)
    obs = load_traffic(traffic) if traffic else None
    return analyze(spec, obs, str(traffic) if traffic else None, **kw)


def ids(report: Report) -> list[str]:
    return [f.rule_id for f in report.findings]


Writer = Callable[[list[dict[str, Any]]], Path]


def test_shadow_endpoint_detected_and_grouped(spec_file: Path, write_traffic: Writer) -> None:
    t = write_traffic(
        [
            {"method": "GET", "path": "/v1/internal/debug", "status": 200, "headers": AUTH},
            {"method": "GET", "path": "/v1/items/1/export", "status": 200, "headers": AUTH},
            {"method": "GET", "path": "/v1/items/2/export", "status": 200, "headers": AUTH},
            {"method": "GET", "path": "/v1/nothing-here", "status": 404},  # server rejected it: not live
        ]
    )
    shadow = [f for f in run(spec_file, t).findings if f.rule_id == "SAG001"]
    assert [(f.method, f.path) for f in shadow] == [("GET", "/internal/debug"), ("GET", "/items/{id}/export")]
    assert shadow[1].evidence["requests"] == 2
    assert all(f.severity is Severity.HIGH for f in shadow)


def test_undocumented_method(spec_file: Path, write_traffic: Writer) -> None:
    t = write_traffic(
        [
            {"method": "DELETE", "path": "/items/9", "status": 204, "headers": AUTH},
            {"method": "OPTIONS", "path": "/items/9", "status": 204},  # CORS preflight: ignored
            {"method": "HEAD", "path": "/items/9", "status": 200, "headers": AUTH},  # served by GET: ignored
        ]
    )
    (f,) = [f for f in run(spec_file, t).findings if f.rule_id == "SAG002"]
    assert (f.method, f.path, f.evidence["documented_methods"]) == ("DELETE", "/items/{id}", ["GET"])


def test_unauthenticated_operation_severity(tmp_path: Path) -> None:
    p = tmp_path / "s.yaml"
    p.write_text(
        "openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths:\n"
        "  /open: {get: {}, post: {}}\n"
        "  /public: {get: {security: []}, put: {security: [{}]}}\n"
    )
    found = {(f.method, f.path): f.severity for f in run(p).findings if f.rule_id == "SAG003"}
    assert found == {
        ("GET", "/open"): Severity.MEDIUM,
        ("POST", "/open"): Severity.HIGH,
        ("GET", "/public"): Severity.INFO,
        ("PUT", "/public"): Severity.LOW,
    }


def test_auth_not_enforced(spec_file: Path, write_traffic: Writer) -> None:
    t = write_traffic(
        [
            {"method": "GET", "path": "/v1/items/3", "status": 200},  # anonymous, accepted: finding
            {"method": "GET", "path": "/v1/items", "status": 401},  # anonymous, rejected: fine
            {"method": "GET", "path": "/v1/status", "status": 200},  # public: fine
            {"method": "POST", "path": "/v1/items", "status": 201, "headers": AUTH},
        ]
    )
    (f,) = [f for f in run(spec_file, t).findings if f.rule_id == "SAG004"]
    assert (f.method, f.path, f.severity) == ("GET", "/items/{id}", Severity.HIGH)


def test_credentials_in_query_from_spec_and_traffic(tmp_path: Path, write_traffic: Writer) -> None:
    p = tmp_path / "s.yaml"
    p.write_text(
        "openapi: 3.0.0\ninfo: {title: t, version: '1'}\nsecurity: [{k: []}]\npaths: {/a: {get: {}}}\n"
        "components: {securitySchemes: {k: {type: apiKey, in: query, name: key}}}\n"
    )
    t = write_traffic([{"method": "GET", "path": "/a?key=1&access_token=2", "status": 200}])
    found = [f for f in run(p, t).findings if f.rule_id == "SAG005"]
    assert [f.evidence.get("parameter") for f in found] == ["key", "access_token"]


def test_unobserved_operation_is_info(spec_file: Path, write_traffic: Writer) -> None:
    t = write_traffic([{"method": "GET", "path": "/items", "status": 200, "headers": AUTH}])
    unobserved = {(f.method, f.path) for f in run(spec_file, t).findings if f.rule_id == "SAG006"}
    assert ("POST", "/items") in unobserved and ("GET", "/items") not in unobserved
    assert all(f.severity is Severity.INFO for f in run(spec_file, t).findings if f.rule_id == "SAG006")


def test_insecure_server_url(tmp_path: Path) -> None:
    p = tmp_path / "s.yaml"
    p.write_text(
        "openapi: 3.0.0\ninfo: {title: t, version: '1'}\nsecurity: [{b: []}]\n"
        "servers: [{url: 'http://api.example.com'}, {url: 'http://localhost:8080'}, {url: 'https://api.example.com'}]\n"
        "paths: {}\n"
    )
    found = [f.evidence["url"] for f in run(p).findings if f.rule_id == "SAG007"]
    assert found == ["http://api.example.com"]


def test_without_traffic_traffic_rules_are_skipped(spec_file: Path) -> None:
    report = run(spec_file)
    assert report.skipped_rules == ["SAG001", "SAG002", "SAG004", "SAG006"]
    assert "SAG003" in report.rules_run


def test_disable_rules(spec_file: Path, write_traffic: Writer) -> None:
    t = write_traffic(
        [{"method": "DELETE", "path": "/items/1", "status": 200, "headers": AUTH}, {"method": "GET", "path": "/x", "status": 200}]
    )
    report = run(spec_file, t, disabled=["sag001", "SAG006"])
    assert "SAG001" not in ids(report) and "SAG006" not in ids(report)
    assert "SAG002" in ids(report)  # produced by the same pass, still enabled
    with pytest.raises(ValueError, match="unknown rule"):
        run(spec_file, disabled=["NOPE"])


def test_findings_sorted_by_severity(spec_file: Path, write_traffic: Writer) -> None:
    t = write_traffic([{"method": "GET", "path": "/shadow", "status": 200}])
    sev = [f.severity for f in run(spec_file, t).findings]
    assert sev == sorted(sev, reverse=True)


def test_ref_path_is_not_shadow(tmp_path: Path, write_traffic: Writer) -> None:
    p = tmp_path / "s.yaml"
    p.write_text("openapi: 3.0.0\npaths:\n  /x/{id}: {$ref: 'other.yaml#/x'}\n")
    t = write_traffic([{"method": "DELETE", "path": "/x/1", "status": 200, "authenticated": True}])
    assert [i for i in ids(run(p, t)) if i in ("SAG001", "SAG002")] == []


def test_example_paths_are_grouped(spec_file: Path, write_traffic: Writer) -> None:
    t = write_traffic([{"method": "GET", "path": "/v1/items/3fa85f64-5717-4562-b3fc-2c963f66afa6", "status": 200}])
    (f,) = [f for f in run(spec_file, t).findings if f.rule_id == "SAG004"]
    assert f.evidence["examples"] == ["/v1/items/{id}"]


# --- gaps found by mutation testing (see docs/quality.md) --------------------


@pytest.mark.parametrize(("status", "reported"), [(404, False), (405, False), (501, False), (500, True), (None, True)])
def test_routes_the_server_rejected_are_not_shadow(spec_file: Path, write_traffic: Writer, status: int | None, reported: bool) -> None:
    rec: dict[str, Any] = {"method": "GET", "path": "/v1/hidden", "headers": AUTH}
    if status is not None:
        rec["status"] = status
    assert ("SAG001" in ids(run(spec_file, write_traffic([rec])))) is reported


def test_shadow_finding_evidence(spec_file: Path, write_traffic: Writer) -> None:
    t = write_traffic([{"method": "GET", "path": f"/v1/hidden/{i}", "status": 200, "headers": AUTH} for i in range(5)])
    (f,) = [f for f in run(spec_file, t).findings if f.rule_id == "SAG001"]
    assert f.path == "/hidden/{id}" and f.line == load_spec(spec_file).paths_line
    assert f.evidence == {"requests": 5, "examples": ["/v1/hidden/{id}"], "statuses": [200]}
    assert f.message == "GET /hidden/{id} is not documented in the OpenAPI contract (5 request(s) observed)."


def test_undocumented_method_evidence_lists_documented_methods(spec_file: Path, write_traffic: Writer) -> None:
    t = write_traffic([{"method": "DELETE", "path": "/v1/items", "status": 204, "headers": AUTH}])
    (f,) = [f for f in run(spec_file, t).findings if f.rule_id == "SAG002"]
    assert f.evidence == {"requests": 1, "documented_methods": ["GET", "POST"], "statuses": [204]}
    assert f.message == "DELETE /items was called but only GET, POST is documented (1 request(s))."
    assert f.line is not None and f.line > 1


def test_only_sensitive_query_names_outside_schemes_are_reported(tmp_path: Path, write_traffic: Writer) -> None:
    p = tmp_path / "s.yaml"
    p.write_text(
        "openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: {/a: {get: {security: [{k: []}]}}, /b: {get: {}}}\n"
        "components: {securitySchemes: {k: {type: apiKey, in: query, name: token}}}\n"
    )
    # `token` belongs to the scheme (reported once from the spec), `page` is not a credential name.
    t = write_traffic(
        [{"method": "GET", "path": "/a?token=1&page=2", "status": 200}, {"method": "GET", "path": "/c/9?password=x", "status": 200}]
    )
    found = [f for f in run(p, t).findings if f.rule_id == "SAG005"]
    assert [(f.method, f.path, f.evidence["parameter"]) for f in found] == [("*", "*", "token"), ("GET", "/c/{id}", "password")]
    assert found[0].message == "Security scheme 'k' sends the API key in the query parameter 'token' (1 operation(s) use it)."


def test_unauthenticated_operation_messages(tmp_path: Path) -> None:
    p = tmp_path / "s.yaml"
    p.write_text("openapi: 3.0.0\ninfo: {title: t, version: '1'}\npaths: {/a: {get: {operationId: getA}, post: {security: []}}}\n")
    found = {f.method: f for f in run(p).findings if f.rule_id == "SAG003"}
    assert found["GET"].message == "GET /a has no authentication: no security requirement applies."
    assert found["GET"].evidence == {"operation_id": "getA", "explicitly_public": False}
    assert found["POST"].message == "POST /a has no authentication: explicitly marked public (`security: []` or `{}`)."
    assert found["POST"].evidence == {"operation_id": None, "explicitly_public": True}
