"""Phases 9-11: tenants, plans, RBAC, tokens, audit, integrations, dashboard read models, tenant isolation, headers."""
import json

import pytest

from app.saas import plans
from saas_util import PLATFORM, Tenant, event


def test_platform_key_required_to_manage_tenants(client, saas_env, monkeypatch):
    body = {"id": "t1", "name": "T1", "plan": "growth"}
    assert client.post("/v1/admin/tenants", json=body).status_code == 401
    assert client.post("/v1/admin/tenants", json=body, headers={"X-API-Key": "nope"}).status_code == 401
    assert client.post("/v1/admin/tenants", json=body, headers=PLATFORM).status_code == 201
    assert client.post("/v1/admin/tenants", json=body, headers=PLATFORM).status_code == 409
    assert client.post("/v1/admin/tenants", json={**body, "id": "t2", "plan": "gold"}, headers=PLATFORM).status_code == 422
    assert client.post("/v1/admin/tenants", json={**body, "id": "../x"}, headers=PLATFORM).status_code == 422
    monkeypatch.setenv("API_KEY", "")
    assert client.post("/v1/admin/tenants", json={**body, "id": "t3"}, headers=PLATFORM).status_code == 503, "no platform key => administration disabled"


def test_tenant_token_is_shown_once_and_stored_hashed(client, saas_env):
    r = client.post("/v1/admin/tenants", json={"id": "t1", "name": "T1"}, headers=PLATFORM).json()
    tok = r["admin_token"]
    assert tok.startswith("sat_") and len(tok) > 40
    from sqlalchemy import select
    from app import db
    from app.saas import models
    with db.get_engine().connect() as c:
        stored = c.execute(select(models.api_tokens.c.token_hash)).scalar()
        agents = c.execute(select(models.agents)).fetchall()
    assert stored != tok and tok not in stored and len(stored) == 64
    listed = client.get("/v1/tenants/t1/tokens", headers={"Authorization": "Bearer " + tok}).json()
    assert tok not in json.dumps(listed) and agents == []


def test_rbac_matrix(client, acme):
    expectations = {   # path -> (method, min role that succeeds)
        ("GET", "/inventory"): "viewer", ("GET", "/overview"): "viewer", ("GET", "/incidents"): "viewer", ("GET", "/drift"): "viewer",
        ("GET", "/events"): "analyst", ("POST", "/inventory/accepted"): "analyst", ("POST", "/drift/evaluate"): "analyst",
        ("GET", "/tokens"): "admin", ("GET", "/audit"): "admin", ("POST", "/policies"): "admin", ("GET", "/ci/webhook-secret"): "admin",
    }
    rank = {"viewer": 1, "analyst": 2, "admin": 3}
    for (method, path), need in expectations.items():
        for role in ("viewer", "analyst", "admin"):
            body = {"route": "/x"} if method == "POST" else None
            if path == "/policies":
                body = {"kind": "block_route", "spec": {"route": "/x"}}
            r = client.request(method, f"/v1/tenants/acme{path}", json=body, headers=acme.tokens[role])
            allowed = rank[role] >= rank[need]
            assert (r.status_code not in (401, 403)) == allowed, (method, path, role, r.status_code)


def test_token_lifecycle(client, acme):
    t = client.post("/v1/tenants/acme/tokens", json={"role": "viewer", "label": "grafana"}, headers=acme.admin).json()
    h = {"Authorization": "Bearer " + t["token"]}
    assert client.get("/v1/tenants/acme/inventory", headers=h).status_code == 200
    assert client.delete(f"/v1/tenants/acme/tokens/{t['id']}", headers=acme.admin).status_code == 200
    assert client.get("/v1/tenants/acme/inventory", headers=h).status_code == 403
    assert client.post("/v1/tenants/acme/tokens", json={"role": "root"}, headers=acme.admin).status_code == 422
    assert client.delete("/v1/tenants/acme/tokens/short", headers=acme.admin).status_code == 422


def test_suspended_tenant_is_cut_off(client, acme):
    assert acme.send([event("acme", "agent-1")]).status_code == 202
    assert client.patch("/v1/admin/tenants/acme", json={"status": "suspended"}, headers=PLATFORM).status_code == 200
    assert acme.send([event("acme", "agent-1")]).status_code == 403
    assert client.get("/v1/tenants/acme/inventory", headers=acme.tokens["viewer"]).status_code == 403
    assert client.get("/v1/tenants/acme/inventory", headers=PLATFORM).status_code == 200, "the operator can still inspect"
    client.patch("/v1/admin/tenants/acme", json={"status": "active"}, headers=PLATFORM)
    assert acme.send([event("acme", "agent-1")]).status_code == 202


def test_plan_change_takes_effect_immediately(client, globex):
    assert globex.post("/contracts", {"service": "s", "spec": {"openapi": "3.0.0", "paths": {"/a": {"get": {"responses": {"200": {"description": "x"}}}}}}}).status_code == 402
    client.patch("/v1/admin/tenants/globex", json={"plan": "enterprise"}, headers=PLATFORM)
    assert globex.post("/contracts", {"service": "s", "spec": {"openapi": "3.0.0", "paths": {"/a": {"get": {"responses": {"200": {"description": "x"}}}}}}}).status_code == 201


def test_agent_limit_per_plan(client, globex, monkeypatch):
    monkeypatch.setitem(plans.PLANS, "growth", plans.Plan("growth", 350, 5_000_000, 2, plans.PLANS["growth"].features))
    assert client.post("/v1/tenants/globex/agents", json={"agent_id": "a2"}, headers=globex.admin).status_code == 201
    assert client.post("/v1/tenants/globex/agents", json={"agent_id": "a3"}, headers=globex.admin).status_code == 402
    assert client.post("/v1/tenants/globex/agents", json={"agent_id": "a2"}, headers=globex.admin).status_code in (402, 409)


def test_enrollment_returns_secrets_once_and_never_lists_them(client, acme):
    a = client.post("/v1/tenants/acme/agents", json={"agent_id": "edge-eu"}, headers=acme.admin).json()
    assert a["api_key"].startswith("sak_") and a["policy_key"] and a["agent_env"]["AGENT_TENANT_ID"] == "acme"
    listing = json.dumps(client.get("/v1/tenants/acme/agents", headers=acme.admin).json())
    assert a["api_key"] not in listing and a["policy_key"] not in listing


def test_settings_validation_and_slack_rules(client, acme, globex):
    assert client.put("/v1/tenants/acme/integrations/slack", json={"url": "https://evil.example/hook"}, headers=acme.admin).status_code == 422
    assert client.put("/v1/tenants/acme/integrations/slack", json={"url": "http://hooks.slack.com/x"}, headers=acme.admin).status_code == 422
    assert client.put("/v1/tenants/acme/integrations/slack", json={"url": "https://hooks.slack.com@evil.example/x"}, headers=acme.admin).status_code == 422
    assert client.put("/v1/tenants/globex/integrations/slack", json={"url": "https://hooks.slack.com/services/T/B/x"}, headers=globex.admin).status_code == 200
    assert client.put("/v1/tenants/acme/settings", json={"event_retention_days": 0}, headers=acme.admin).status_code == 422
    assert client.put("/v1/tenants/acme/settings", json={"bola_ignore_principals": ["alice"]}, headers=acme.admin).status_code == 422
    s = client.put("/v1/tenants/acme/settings", json={"event_retention_days": 7}, headers=acme.admin).json()
    assert s["event_retention_days"] == 7 and s["store_body_samples"] is False


def test_audit_log_and_csv_export_is_formula_safe(client, acme, globex):
    client.post("/v1/tenants/acme/tokens", json={"role": "viewer", "label": "=HYPERLINK(\"http://x\")"}, headers=acme.admin)
    from app.saas import routes_admin
    assert routes_admin._csv_safe("=1+1") == "'=1+1" and routes_admin._csv_safe("@x") == "'@x" and routes_admin._csv_safe("ok") == "ok"
    audit = client.get("/v1/tenants/acme/audit", headers=acme.admin).json()
    assert any(a["action"] == "token.create" for a in audit) and any(a["action"] == "agent.enroll" for a in audit)
    csv_ = client.get("/v1/tenants/acme/audit?format=csv", headers=acme.admin)
    assert csv_.status_code == 200 and "text/csv" in csv_.headers["content-type"]
    import csv
    import io
    cells = [c for row in csv.reader(io.StringIO(csv_.text)) for c in row]
    assert not [c for c in cells if c[:1] in ("=", "+", "-", "@")], "no cell may start with a spreadsheet formula character"
    assert client.get("/v1/tenants/globex/audit?format=csv", headers=globex.admin).status_code == 402
    assert client.get("/v1/tenants/acme/audit", headers=acme.tokens["analyst"]).status_code == 403


def test_overview_and_security_report_for_the_dashboard(client, acme):
    acme.post("/contracts", {"service": "orders", "spec": {"openapi": "3.0.0", "paths": {"/orders": {"get": {"responses": {"200": {"description": "ok"}}}}}}})
    v = {"violation": True, "rule": "r", "param": "id", "claim": "sub"}
    acme.send([event("acme", "agent-1", route="/orders"), event("acme", "agent-1", route="/admin", status=200),
               event("acme", "agent-1", route="/accounts/{id}", principal="m", objects=("x",), bola=v)])
    ov = acme.get("/overview").json()
    assert len(ov["events"]["series_24h"]) == 24 and ov["events"]["last_24h"] == 3 and ov["events"]["stored"] == 3
    assert ov["inventory"]["shadow"] == 2 and ov["incidents"]["indication"] == 1 and ov["agents"]["online"] == 1
    assert ov["posture"]["score"] < 100 and set(ov["posture"]["penalties"]) >= {"shadow_apis", "bola_evidence", "drift_critical"}
    rep = acme.get("/reports/security").json()
    assert rep["top_incidents"] and rep["shadow_apis"] and rep["posture"]["score"] == ov["posture"]["score"]
    md = client.get("/v1/tenants/acme/reports/security?format=md", headers=acme.tokens["viewer"])
    assert md.status_code == 200 and md.text.startswith("# Security report") and "Posture score" in md.text


def test_reports_are_enterprise_only(globex):
    assert globex.get("/reports/security").status_code == 402
    assert globex.get("/overview").status_code == 200


# ---- Phase 11: isolation & hardening ---------------------------------------------------------------------------------

TENANT_PATHS = ["/overview", "/inventory", "/openapi", "/incidents", "/drift", "/contracts", "/policies", "/agents", "/tokens", "/audit",
                "/usage", "/settings", "/events", "/data-protection/classification", "/reports/security"]


@pytest.mark.parametrize("path", TENANT_PATHS)
def test_a_tenant_token_never_works_on_another_tenant(client, acme, globex, path):
    other = client.get(f"/v1/tenants/globex{path}", headers=acme.admin)
    assert other.status_code == 403
    unknown = client.get(f"/v1/tenants/ghost{path}", headers=acme.admin)
    assert unknown.status_code == other.status_code, "unknown and foreign tenants are indistinguishable"
    assert client.get(f"/v1/tenants/acme{path}", headers=acme.admin).status_code in (200, 402)


def test_data_never_crosses_tenants(acme, globex):
    acme.send([event("acme", "agent-1", route="/only/acme", principal="alice", objects=("o",))])
    globex.send([event("globex", "agent-1", route="/only/globex")])
    assert [i["route"] for i in acme.get("/inventory").json()["items"]] == ["/only/acme"]
    assert [i["route"] for i in globex.get("/inventory").json()["items"]] == ["/only/globex"]
    assert "/only/acme" not in json.dumps(globex.get("/events", role="analyst").json())
    assert "/only/globex" not in json.dumps(acme.get("/openapi", params={"scope": "all"}).json())


def test_malformed_credentials(client, acme):
    for h in ({}, {"Authorization": "Bearer"}, {"Authorization": "Basic abc"}, {"Authorization": "Bearer sat_" + "A" * 43},
              {"Authorization": "Bearer sak_" + "A" * 43}, {"X-API-Key": "wrong"}):
        assert client.get("/v1/tenants/acme/inventory", headers=h).status_code in (401, 403)
    assert client.get("/v1/tenants/acme/inventory", headers=acme.agent).status_code == 403


def test_tenant_id_path_is_validated(client, acme):
    for bad in ("..%2f..", "a b", "x" * 80, "-start"):
        assert client.get(f"/v1/tenants/{bad}/inventory", headers=acme.admin).status_code in (404, 422)


def test_api_responses_are_not_cacheable_and_have_security_headers(client, acme):
    r = client.get("/v1/tenants/acme/inventory", headers=acme.admin)
    assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"] == "nosniff"
    assert client.get("/healthz").headers["x-content-type-options"] == "nosniff"


def test_legacy_endpoints_still_work_alongside(client, saas_env):
    assert client.get("/healthz").json() == {"status": "ok"}
    assert client.get("/drift", headers=PLATFORM).status_code == 200
    assert client.get("/drift").status_code == 401, "legacy API key semantics unchanged"


def test_secrets_never_appear_in_responses_or_audit(client, acme):
    r = client.post("/v1/tenants/acme/agents", json={"agent_id": "zz"}, headers=acme.admin).json()
    audit = json.dumps(client.get("/v1/tenants/acme/audit", headers=acme.admin).json())
    assert r["api_key"] not in audit and r["policy_key"] not in audit and acme.admin["Authorization"].split()[1] not in audit


def test_whoami_for_ui(client, acme, globex):
    me = client.get("/v1/tenants/acme/me", headers=acme.tokens["analyst"]).json()
    assert me["role"] == "analyst" and me["plan"] == "enterprise" and "spec_drift" in me["features"]
    g = client.get("/v1/tenants/globex/me", headers=globex.tokens["viewer"]).json()
    assert g["role"] == "viewer" and "spec_drift" not in g["features"] and g["platform_operator"] is False
    assert client.get("/v1/tenants/acme/me", headers=globex.admin).status_code == 403
