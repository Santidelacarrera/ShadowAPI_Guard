"""Phases 3-4: inventory with Shadow API classification, and OpenAPI reconstruction, per tenant."""
import json

from saas_util import event

SPEC = {
    "openapi": "3.0.3", "info": {"title": "orders", "version": "1.2.0"},
    "paths": {
        "/orders/{orderId}": {"get": {
            "parameters": [{"name": "orderId", "in": "path", "required": True, "schema": {"type": "string"}},
                           {"name": "expand", "in": "query", "schema": {"type": "string"}}],
            "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Order"}}}}}}},
        "/orders": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "required": ["item"], "properties": {"item": {"type": "string"}, "qty": {"type": "integer"}}}}}},
            "responses": {"201": {"description": "created"}}}},
    },
    "components": {"schemas": {"Order": {"type": "object", "required": ["id", "name"],
                                         "properties": {"id": {"type": "integer"}, "name": {"type": "string"}}}}},
}


def contract(tenant, spec=SPEC, service="orders", version="1.2.0"):
    return tenant.post("/contracts", {"service": service, "version": version, "source_ref": "abc123", "spec": spec})


def test_classifies_shadow_documented_and_untracked_noise(acme):
    assert contract(acme).status_code == 201
    acme.send([
        event("acme", "agent-1", route="/orders/{id}", query=("expand",)),
        event("acme", "agent-1", route="/admin/debug"),
        event("acme", "agent-1", route="/admin/debug"),
        event("acme", "agent-1", method="POST", route="/orders", status=201),
        event("acme", "agent-1", route="/nothing/here", status=404),
    ])
    inv = acme.get("/inventory").json()
    by = {(i["method"], i["route"]): i for i in inv["items"]}
    assert by[("GET", "/orders/{id}")]["classification"] == "documented"
    assert by[("GET", "/admin/debug")]["classification"] == "shadow" and by[("GET", "/admin/debug")]["hits"] == 2
    assert ("GET", "/nothing/here") not in by, "a route that only ever answered 404 is not an endpoint"
    assert inv["summary"]["shadow"] == 1 and inv["summary"]["documented"] == 2
    assert [i["route"] for i in acme.get("/inventory?classification=shadow").json()["items"]] == ["/admin/debug"]
    assert acme.get("/inventory?include_noise=true").json()["summary"]["total"] == 4


def test_ui_contract_for_inventory(acme):
    contract(acme)
    acme.send([event("acme", "agent-1", method=m, route=f"/admin/{m.lower()}") for m in ("GET", "POST", "PUT", "DELETE", "PATCH")] +
              [event("acme", "agent-1", route="/orders/{id}")])
    items = {i["method"]: i for i in acme.get("/inventory").json()["items"] if i["classification"] == "shadow"}
    assert {m: items[m]["ui"]["method_badge"] for m in items} == {"GET": "emerald", "POST": "blue", "PUT": "amber", "PATCH": "violet", "DELETE": "red"}
    assert items["GET"]["audit_tag"] == "Shadow API" and items["GET"]["ui"]["tag_tone"] == "red"
    doc = [i for i in acme.get("/inventory").json()["items"] if i["classification"] == "documented"][0]
    assert doc["audit_tag"] == "Contrato Oficial" and doc["ui"]["tag_tone"] == "emerald"


def test_without_contract_everything_is_undocumented_not_shadow(acme):
    acme.send([event("acme", "agent-1", route="/x")])
    assert acme.get("/inventory").json()["items"][0]["classification"] == "undocumented"


def test_accepting_an_endpoint_removes_it_from_shadow(acme):
    contract(acme)
    acme.send([event("acme", "agent-1", route="/healthz")])
    assert acme.get("/inventory").json()["summary"]["shadow"] == 1
    r = acme.post("/inventory/accepted", {"method": "GET", "route": "/healthz", "reason": "k8s probe"}, role="analyst")
    assert r.status_code == 201
    inv = acme.get("/inventory").json()
    assert inv["summary"]["shadow"] == 0 and inv["items"][0]["classification"] == "accepted"
    assert acme.post("/inventory/accepted", {"route": "/x"}, role="viewer").status_code == 403


def test_unused_contract_operations_are_reported(acme):
    contract(acme)
    acme.send([event("acme", "agent-1", route="/orders/{id}")])
    assert [(u["method"], u["route"]) for u in acme.get("/inventory").json()["unused"]] == [("POST", "/orders")]


def test_openapi_reconstruction_from_traffic(acme):
    acme.send([
        event("acme", "agent-1", route="/internal/report/{id}", query=("format", "page"),
              resp_body=json.dumps({"id": 7, "owner": "a@b.co", "total": 12.5, "paid": True})),
        event("acme", "agent-1", route="/internal/report/{id}", query=("format",),
              resp_body=json.dumps({"id": 8, "owner": "c@d.cl", "total": 3.0, "paid": False, "note": "x"})),
        event("acme", "agent-1", method="POST", route="/internal/report", status=201, req_body='{"title":"t"}'),
    ])
    doc = acme.get("/openapi?scope=all").json()
    assert doc["openapi"] == "3.1.0"
    get = doc["paths"]["/internal/report/{id}"]["get"]
    names = {(p["name"], p["in"]) for p in get["parameters"]}
    assert names == {("id", "path"), ("format", "query"), ("page", "query")}
    schema = get["responses"]["200"]["content"]["application/json"]["schema"]
    assert schema["properties"]["id"] == {"type": "integer"} and schema["properties"]["total"] == {"type": "number"}
    assert schema["properties"]["owner"]["x-pii"] == ["EMAIL"]
    assert schema["required"] == ["id", "owner", "paid", "total"], "required = intersection across samples"
    assert doc["paths"]["/internal/report"]["post"]["requestBody"]["content"]["application/json"]["schema"]["properties"]["title"]
    assert "a@b.co" not in json.dumps(doc), "values never reach the reconstructed spec"


def test_shadow_scope_excludes_documented_endpoints(acme):
    contract(acme)
    acme.send([event("acme", "agent-1", route="/orders/{id}"), event("acme", "agent-1", route="/secret")])
    shadow = acme.get("/openapi?scope=shadow").json()["paths"]
    assert list(shadow) == ["/secret"]
    assert set(acme.get("/openapi?scope=all").json()["paths"]) == {"/orders/{id}", "/secret"}


def test_growth_plan_has_discovery_but_not_ci_contracts(globex):
    globex.send([event("globex", "agent-1", route="/a")])
    assert globex.get("/inventory").status_code == 200 and globex.get("/openapi").status_code == 200
    r = contract(globex)
    assert r.status_code == 402 and "ci_integration" in r.json()["detail"]
    assert globex.get("/drift").status_code == 402


def test_invalid_contracts_are_rejected(acme):
    for bad in ("not: [valid", {"swagger": "2.0"}, {"openapi": "3.0.0", "paths": {}}, {"openapi": "3.0.0", "paths": {"/a": {"x-foo": 1}}}):
        r = contract(acme, bad)
        assert r.status_code == 422, bad
