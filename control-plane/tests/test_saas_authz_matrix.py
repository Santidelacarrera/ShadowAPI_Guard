"""Authorization matrix generated from the live route table.

Every /v1 route must declare its access policy (`dep.authz`); this test then attacks each one with every kind of caller and
checks the outcome against the declared policy: anonymous, garbage token, agent key, another tenant's admin, every role of the
right tenant, and a plan without the feature. A new route that forgets authentication fails the first test, so the matrix
cannot silently fall out of date. It is the repeatable, in-repo part of the security review — not a substitute for an
independent penetration test.
"""
import re

import pytest
from fastapi.routing import APIRoute

from app.main import app
from app.saas import routes_admin, routes_agent, routes_sso, routes_tenant
from app.saas import plans
from app.saas.security import ROLE_RANK
from saas_util import Tenant

# The ONLY /v1 routes allowed to be reachable without a credential. Each does its own validation (see its module).
PUBLIC = {
    ("GET", "/v1/auth/oidc/config"), ("GET", "/v1/auth/sso/methods"),
    ("GET", "/v1/auth/saml/{tenant_id}/metadata"), ("GET", "/v1/auth/saml/{tenant_id}/login"), ("POST", "/v1/auth/saml/{tenant_id}/acs"), ("POST", "/v1/auth/saml/{tenant_id}/slo"),
    ("POST", "/v1/auth/logout"),
    ("POST", "/v1/tenants/{tenant_id}/contracts/webhook"),       # authenticated by HMAC signature / GitLab token, tested below
}


def _authz(dependant) -> dict | None:
    for d in dependant.dependencies:
        a = getattr(d.call, "authz", None)
        if a:
            return a
        sub = _authz(d)
        if sub:
            return sub
    return None


# Read the routers themselves, not `app.routes`: recent FastAPI versions wrap included routers lazily, so the app's route list
# no longer exposes individual routes (the matrix silently became empty in CI). Router paths already include their prefix.
ROUTERS = (routes_agent.router, routes_admin.router, routes_admin.auth_router, routes_tenant.router,
           routes_sso.admin_router, routes_sso.auth_router, routes_sso.scim_router)


def routes():
    out = []
    for router in ROUTERS:
        for r in router.routes:
            if isinstance(r, APIRoute) and r.path.startswith("/v1"):
                for m in sorted(r.methods - {"HEAD", "OPTIONS"}):
                    out.append((m, r.path, _authz(r.dependant)))
    return out


ROUTES = routes()
TENANT_ROUTES = [(m, p, a) for m, p, a in ROUTES if a and a["kind"] == "tenant"]


def fill(path: str, tenant: str) -> str:
    return re.sub(r"\{(\w+)\}", lambda m: tenant if m.group(1) == "tenant_id" else "1", path)


def call(client, method, path, headers=None):
    kw = {"headers": headers or {}, "follow_redirects": False}
    if method in ("POST", "PUT", "PATCH"):
        kw["json"] = {"__attack__": True}
    return client.request(method, path, **kw)


def test_the_matrix_covers_the_whole_api():
    assert len(ROUTES) > 60 and len(TENANT_ROUTES) > 40


def test_no_v1_route_is_registered_outside_the_audited_routers():
    """Every /v1 path the live OpenAPI document exposes must come from one of the routers above."""
    audited = {r.path for router in ROUTERS for r in router.routes if isinstance(r, APIRoute)}
    exposed = {p for p in app.openapi()["paths"] if p.startswith("/v1")}
    assert exposed <= audited, f"v1 paths outside the matrix: {sorted(exposed - audited)}"
    assert len(exposed) > 50


def test_every_v1_route_declares_an_access_policy_or_is_explicitly_public():
    undeclared = sorted((m, p) for m, p, a in ROUTES if a is None and (m, p) not in PUBLIC)
    assert not undeclared, f"routes without an authentication policy: {undeclared}"
    stale = sorted(PUBLIC - {(m, p) for m, p, a in ROUTES if a is None})
    assert not stale, f"PUBLIC lists routes that no longer exist or became protected: {stale}"


def test_tenant_routes_are_all_under_a_tenant_path():
    for m, p, a in TENANT_ROUTES:
        assert "{tenant_id}" in p, (m, p)


@pytest.fixture()
def world(client, saas_env):
    return {"acme": Tenant(client, "acme", "enterprise"), "globex": Tenant(client, "globex", "growth")}


def ids(items):
    return [f"{m} {p}" for m, p, _ in items]


@pytest.mark.parametrize("method,path,policy", TENANT_ROUTES, ids=ids(TENANT_ROUTES))
def test_credential_less_and_foreign_callers_are_refused(client, world, method, path, policy):
    acme, globex = world["acme"], world["globex"]
    url = fill(path, "acme")
    for who, headers in (("anonymous", {}), ("garbage token", {"Authorization": "Bearer sat_not-a-real-token"}),
                         ("jwt-looking garbage", {"Authorization": "Bearer eyJhbGciOiJub25lIn0.e30."}),
                         ("agent key", acme.agent), ("wrong platform key", {"X-API-Key": "nope"}),
                         ("another tenant's admin", globex.admin), ("another tenant's viewer", globex.tokens["viewer"])):
        r = call(client, method, url, headers)
        assert r.status_code in (401, 403), f"{who}: {method} {url} -> {r.status_code}"


@pytest.mark.parametrize("method,path,policy", TENANT_ROUTES, ids=ids(TENANT_ROUTES))
def test_each_role_gets_exactly_what_the_policy_declares(client, world, method, path, policy):
    acme = world["acme"]
    url = fill(path, "acme")
    for role in ("viewer", "analyst", "admin", "ci"):
        allowed = policy["allow_ci"] if role == "ci" else ROLE_RANK[role] >= ROLE_RANK[policy["min_role"]]
        r = call(client, method, url, acme.tokens[role])
        assert r.status_code < 500, f"{role} {method} {url} -> {r.status_code} {r.text[:200]}"
        if allowed:
            assert r.status_code not in (401, 403), f"{role} should be allowed on {method} {url}, got {r.status_code}"
        else:
            assert r.status_code == 403, f"{role} must be refused on {method} {url}, got {r.status_code}"


@pytest.mark.parametrize("method,path,policy", [x for x in TENANT_ROUTES if x[2]["feature"]], ids=ids([x for x in TENANT_ROUTES if x[2]["feature"]]))
def test_plan_gated_features_are_enforced_server_side(client, world, method, path, policy):
    globex = world["globex"]
    if plans.has_feature("growth", policy["feature"]):
        pytest.skip("feature is part of the growth plan")
    r = call(client, method, fill(path, "globex"), globex.tokens["admin"])      # admin passes every role check, so a 402 can only come from the plan
    assert r.status_code == 402, f"{method} {path}: growth tenant must get 402, got {r.status_code}"


def test_a_suspended_tenant_is_refused_everywhere(client, world):
    acme = world["acme"]
    client.patch("/v1/admin/tenants/acme", headers={"X-API-Key": "platform-key"}, json={"status": "suspended"})
    for m, p, a in TENANT_ROUTES:
        r = call(client, m, fill(p, "acme"), acme.admin)
        assert r.status_code == 403, f"{m} {p} -> {r.status_code}"
    assert client.post("/v1/events", json={}, headers=acme.agent).status_code in (401, 403)


@pytest.mark.parametrize("method,path,policy", [x for x in ROUTES if x[2] and x[2]["kind"] == "platform"],
                         ids=ids([x for x in ROUTES if x[2] and x[2]["kind"] == "platform"]))
def test_platform_routes_need_the_platform_key(client, world, method, path, policy):
    acme = world["acme"]
    url = fill(path, "acme")
    for headers in ({}, acme.admin, acme.agent, {"X-API-Key": "wrong"}):
        assert call(client, method, url, headers).status_code in (401, 403, 503)
    assert call(client, method, url, {"X-API-Key": "platform-key"}).status_code not in (401, 403)


@pytest.mark.parametrize("method,path,policy", [x for x in ROUTES if x[2] and x[2]["kind"] == "agent"], ids=ids([x for x in ROUTES if x[2] and x[2]["kind"] == "agent"]))
def test_agent_routes_refuse_user_credentials(client, world, method, path, policy):
    acme = world["acme"]
    for headers in ({}, acme.admin, {"X-API-Key": "platform-key"}, {"Authorization": "Bearer sak_forged"}):
        assert call(client, method, fill(path, "acme"), headers).status_code in (401, 403)


@pytest.mark.parametrize("method,path,policy", [x for x in ROUTES if x[2] and x[2]["kind"] == "scim"], ids=ids([x for x in ROUTES if x[2] and x[2]["kind"] == "scim"]))
def test_scim_routes_refuse_everything_but_the_scim_token(client, world, method, path, policy):
    acme = world["acme"]
    for headers in ({}, acme.admin, acme.agent, {"X-API-Key": "platform-key"}, {"Authorization": "Bearer scim_forged"}):
        assert call(client, method, fill(path, "acme"), headers).status_code in (401, 403)


def test_tokens_of_one_tenant_never_read_anothers_data(client, world):
    """Data written by acme must be invisible to globex through every GET that returns tenant data."""
    acme, globex = world["acme"], world["globex"]
    from saas_util import event
    assert acme.send([event("acme", "agent-1", route="/secret/{id}", principal="p1", objects=("o1",))]).status_code == 202
    for m, p, a in TENANT_ROUTES:
        if m != "GET":
            continue
        r = call(client, "GET", fill(p, "globex"), globex.tokens["admin"])
        assert "/secret/" not in r.text, f"acme's route leaked through GET {p}"


def test_unauthenticated_endpoints_do_not_reveal_which_tenants_exist(client, world):
    a = client.get("/v1/auth/saml/acme/login", follow_redirects=False)
    b = client.get("/v1/auth/saml/does-not-exist/login", follow_redirects=False)
    assert (a.status_code, a.json()) == (b.status_code, b.json())        # unconfigured real tenant == unknown tenant
    a = client.get("/v1/auth/sso/methods?tenant=acme")
    b = client.get("/v1/auth/sso/methods?tenant=does-not-exist")
    assert (a.status_code, a.json()) == (b.status_code, b.json())


def test_security_headers_on_api_responses(client, world):
    r = client.get("/v1/tenants/acme/me", headers=world["acme"].admin)
    assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"] == "nosniff"
    r = client.get("/v1/tenants/acme/me")
    assert r.headers["cache-control"] == "no-store", "error responses are not cacheable either"


def test_the_ci_webhook_needs_a_valid_signature(client, world):
    url = "/v1/tenants/acme/contracts/webhook"
    body = b'{"service":"s","version":"1","spec":{"openapi":"3.0.0","paths":{}}}'
    for headers in ({}, {"X-Hub-Signature-256": "sha256=" + "0" * 64}, {"X-Gitlab-Token": "wrong"}, {"X-Hub-Signature-256": "garbage"}):
        r = client.post(url, content=body, headers={"Content-Type": "application/json", **headers})
        assert r.status_code in (401, 403), headers
    assert client.post("/v1/tenants/globex/contracts/webhook", content=body, headers={"Content-Type": "application/json"}).status_code in (401, 402, 403)
