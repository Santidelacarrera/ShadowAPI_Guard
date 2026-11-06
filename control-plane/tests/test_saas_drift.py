"""Phases 6-7: contract registry + Specification Drift (every kind), CI webhooks, data classification."""
import hashlib
import hmac
import json

from saas_util import event

SPEC = {
    "openapi": "3.0.3", "info": {"title": "orders", "version": "1.0.0"},
    "paths": {
        "/orders/{orderId}": {"get": {
            "parameters": [{"name": "orderId", "in": "path", "required": True, "schema": {"type": "string"}},
                           {"name": "expand", "in": "query", "schema": {"type": "string"}}],
            "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Order"}}}}}}},
        "/orders": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "required": ["item"], "properties": {"item": {"type": "string"}}}}}},
            "responses": {"201": {"description": "created"}}}},
    },
    "components": {"schemas": {"Order": {"type": "object", "required": ["id", "name"], "properties": {
        "id": {"type": "integer"}, "name": {"type": "string"}, "contact": {"type": "string", "format": "email"}}}}},
}


def setup(acme, spec=SPEC):
    r = acme.post("/contracts", {"service": "orders", "version": "1.0.0", "source_ref": "sha1", "spec": spec})
    assert r.status_code == 201, r.text
    return r.json()


def finds(acme, **q):
    qs = "&".join(f"{k}={v}" for k, v in q.items())
    return acme.get("/drift" + ("?" + qs if qs else "")).json()


def kinds(d):
    return {(f["kind"], f["method"], f["route"], f["field"]) for f in d["items"]}


def get_order(**kw):
    return event("acme", "agent-1", route="/orders/{id}", **kw)


def test_conforming_traffic_produces_no_findings(acme):
    setup(acme)
    acme.send([get_order(query=("expand",), resp_body=json.dumps({"id": i, "name": "n", "contact": "a@b.co"})) for i in range(6)])
    assert finds(acme)["items"] == []


def test_extra_sensitive_fields_are_critical_and_alert_slack(client, acme):
    from app import notify
    sent = []
    notify._sender = lambda url, payload: sent.append((url, payload["text"]))
    assert client.put("/v1/tenants/acme/integrations/slack", json={"url": "https://hooks.slack.com/services/T0/B0/xyz"}, headers=acme.admin).status_code == 200
    setup(acme)
    leak = {"id": 123, "name": "John", "internal_salary": 9500000, "personal_email": "john@example.com"}
    acme.send([get_order(resp_body=json.dumps(leak))])
    d = finds(acme)
    by = {f["field"]: f for f in d["items"]}
    assert by["internal_salary"]["kind"] == "unexpected_sensitive_data" and by["internal_salary"]["severity"] == "critical"
    assert by["personal_email"]["kind"] == "unexpected_sensitive_data" and by["personal_email"]["sensitive"] is True
    assert by["personal_email"]["detail"]["pii"] == ["EMAIL"], "the value was redacted server side and typed by its marker"
    assert d["summary"]["by_severity"]["critical"] >= 1 and d["summary"]["sensitive"] == 2
    assert sent and sent[0][0].startswith("https://hooks.slack.com/") and "unexpected_sensitive_data" in sent[0][1]
    assert "john@example.com" not in json.dumps(d) and "9500000" not in json.dumps(d), "findings carry paths and types, never values"


def test_every_drift_kind(acme):
    setup(acme)
    # every sample carries a date where the contract declares an e-mail (mixed samples would merge to "no format")
    base = lambda **b: {"id": 1, "name": "n", "contact": "2020-01-01", **b}   # noqa: E731
    evs = [
        get_order(query=("expand", "debug"), resp_body=json.dumps(base())),                                   # new_parameter
        get_order(resp_body=json.dumps(base(id="abc"))),                                                      # type_change
        get_order(resp_body=json.dumps(base(extra_flag=True))),                                               # extra_response_field
        event("acme", "agent-1", method="DELETE", route="/orders/{id}", status=204),                            # undeclared_method
        event("acme", "agent-1", route="/admin/export", status=200),                                          # new_endpoint
        event("acme", "agent-1", method="POST", route="/orders", status=202, req_body='{"item":"x","coupon":"c"}'),  # undeclared_status + new_request_field
    ]
    acme.send(evs)
    k = kinds(finds(acme))
    assert ("new_parameter", "GET", "/orders/{id}", "debug") in k
    assert ("type_change", "GET", "/orders/{id}", "id") in k
    assert ("format_change", "GET", "/orders/{id}", "contact") in k
    assert ("extra_response_field", "GET", "/orders/{id}", "extra_flag") in k
    assert ("undeclared_method", "DELETE", "/orders/{id}", "") in k
    assert ("new_endpoint", "GET", "/admin/export", "") in k
    assert ("undeclared_status", "POST", "/orders", "202") in k
    assert ("new_request_field", "POST", "/orders", "coupon") in k
    by = {f["kind"]: f for f in finds(acme)["items"]}
    assert by["type_change"]["breaking"] is True and by["undeclared_method"]["severity"] == "high" and by["new_endpoint"]["severity"] == "high"
    assert by["new_request_field"]["severity"] == "low"


def test_absence_findings_need_enough_samples(acme):
    setup(acme)
    acme.send([get_order(resp_body=json.dumps({"id": i})) for i in range(3)])
    assert not [f for f in finds(acme)["items"] if f["kind"] in ("missing_field", "required_change")], "3 samples is not evidence of absence"
    acme.send([get_order(resp_body=json.dumps({"id": i})) for i in range(10, 16)])
    d = finds(acme)
    mf = [f for f in d["items"] if f["kind"] == "missing_field"]
    assert mf and mf[0]["field"] == "name" and mf[0]["breaking"] is True and d["summary"]["breaking"] >= 1


def test_required_becomes_optional(acme):
    setup(acme)
    acme.send([get_order(resp_body=json.dumps({"id": i, "name": "n"} if i % 2 else {"id": i})) for i in range(8)])
    assert ("required_change", "GET", "/orders/{id}", "name") in kinds(finds(acme))


def test_new_contract_version_supersedes_and_resolves(acme):
    setup(acme)
    acme.send([get_order(resp_body=json.dumps({"id": 1, "name": "n", "plan": "gold"}))])
    assert ("extra_response_field", "GET", "/orders/{id}", "plan") in kinds(finds(acme))
    v2 = json.loads(json.dumps(SPEC))
    v2["components"]["schemas"]["Order"]["properties"]["plan"] = {"type": "string"}
    r = acme.post("/contracts", {"service": "orders", "version": "1.1.0", "source_ref": "sha2", "spec": v2}).json()
    assert r["duplicate"] is False
    assert ("extra_response_field", "GET", "/orders/{id}", "plan") not in kinds(finds(acme))
    again = acme.post("/contracts", {"service": "orders", "version": "1.1.0", "spec": v2}).json()
    assert again["duplicate"] is True and again["contract_id"] == r["contract_id"]
    assert [c["active"] for c in acme.get("/contracts").json()].count(True) == 1


def test_findings_triage_and_accepted_stays_accepted(acme):
    setup(acme)
    acme.send([get_order(resp_body=json.dumps({"id": 1, "name": "n", "plan": "gold"}))])
    f = [x for x in finds(acme)["items"] if x["field"] == "plan"][0]
    assert acme.post(f"/drift/{f['id']}/status", {"status": "accepted"}, role="viewer").status_code == 403
    assert acme.post(f"/drift/{f['id']}/status", {"status": "accepted"}, role="analyst").status_code == 200
    acme.send([get_order(resp_body=json.dumps({"id": 2, "name": "n", "plan": "gold"}))])
    assert not [x for x in finds(acme)["items"] if x["field"] == "plan"]
    assert [x for x in finds(acme, status="accepted")["items"] if x["field"] == "plan"]


def test_diff_view_contract_for_the_ui(acme):
    setup(acme)
    acme.send([get_order(resp_body=json.dumps({"id": 1, "name": "n", "contact": "a@b.co", "secret_note": "x", "personal_email": "j@x.co"}))])
    f = [x for x in finds(acme)["items"] if x["field"] == "personal_email"][0]
    d = acme.get(f"/drift/{f['id']}/diff").json()
    rows = {r["path"]: r for r in d["rows"]}
    assert rows["id"]["status"] == "same" and rows["personal_email"]["status"] == "extra" and rows["personal_email"]["sensitive"] is True
    assert rows["personal_email"]["highlight"] is True and rows["personal_email"]["pii"] == ["EMAIL"]
    assert d["expected"]["properties"]["id"]["type"] == ["integer"] and "personal_email" in d["observed"]["properties"]
    assert acme.get("/drift/99999/diff").status_code == 404


def test_ci_webhook_github_and_gitlab(client, acme, globex):
    secret = acme.get("/ci/webhook-secret", role="admin").json()["secret"]
    payload = json.dumps({"service": "orders", "version": "9.9.9", "source_ref": "gh-run-1", "spec": SPEC}).encode()
    sig = "sha256=" + hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()
    url = "/v1/tenants/acme/contracts/webhook"
    assert client.post(url, content=payload, headers={"X-Hub-Signature-256": sig}).status_code == 201
    assert client.post(url, content=payload, headers={"X-Hub-Signature-256": "sha256=" + "0" * 64}).status_code == 401
    assert client.post(url, content=payload).status_code == 401
    assert client.post(url, content=payload, headers={"X-Gitlab-Token": secret}).status_code == 201
    assert client.post(url, content=payload, headers={"X-Gitlab-Token": "wrong"}).status_code == 401
    # a signature made with another tenant's secret is useless here, and growth tenants have no CI integration
    gsecret = hmac.new(b"x", payload, hashlib.sha256).hexdigest()
    assert client.post(url, content=payload, headers={"X-Hub-Signature-256": "sha256=" + gsecret}).status_code == 401
    assert client.post("/v1/tenants/globex/contracts/webhook", content=payload, headers={"X-Gitlab-Token": secret}).status_code == 403
    assert client.post("/v1/tenants/nobody/contracts/webhook", content=payload, headers={"X-Gitlab-Token": secret}).status_code == 403
    # rotating the secret invalidates the old one
    acme.post("/ci/webhook-secret/rotate")
    assert client.post(url, content=payload, headers={"X-Gitlab-Token": secret}).status_code == 401


def test_ci_token_can_publish_contracts_but_nothing_else(client, acme):
    assert acme.post("/contracts", {"service": "orders", "spec": SPEC}, role="ci").status_code == 201
    assert acme.get("/inventory", role="ci").status_code == 403
    assert acme.get("/drift", role="ci").status_code == 403
    assert acme.post("/contracts", {"service": "orders", "spec": SPEC}, role="viewer").status_code == 403


def test_data_classification_and_masking_proposal(client, acme):
    setup(acme)
    acme.send([get_order(resp_body=json.dumps({"id": 1, "name": "n", "internal_salary": 5, "personal_email": "j@x.co", "diagnosis": "x"}))])
    rep = acme.get("/data-protection/classification").json()
    fields = {(f["field"], f["category"], f["source"]) for e in rep["endpoints"] for f in e["fields"]}
    assert ("internal_salary", "financial", "name") in fields
    assert ("personal_email", "email", "marker") in fields and ("diagnosis", "health", "name") in fields
    assert rep["summary"]["by_category"]["financial"] == 1
    p = acme.post("/data-protection/masking-proposal", {"route": "/orders/{id}", "mode": "monitor"})
    assert p.status_code == 201 and p.json()["status"] == "draft" and p.json()["kind"] == "mask_field"
    assert set(p.json()["spec"]["fields"]) == {"diagnosis", "internal_salary", "personal_email"}
    assert acme.post("/data-protection/masking-proposal", {"route": "/nothing"}).status_code == 404


def test_growth_tenant_cannot_use_masking_policies_but_gets_classification(globex):
    globex.send([event("globex", "agent-1", route="/a", resp_body=json.dumps({"salary": 1}))])
    assert globex.get("/data-protection/classification").status_code == 200
    assert globex.post("/data-protection/masking-proposal", {"route": "/a"}).status_code == 402
