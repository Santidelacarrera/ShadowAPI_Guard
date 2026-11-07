"""SCIM 2.0 provisioning and its effect on SSO: deprovisioning is immediate, JIT is off once SCIM is on."""
import time
from datetime import datetime, timezone

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

import saml_util as su
from app.saas import oidc
from saml_util import RETURN_URL
from test_saas_saml import Flow, bearer, cfg_body, token_of  # noqa: F401  (fixtures below reuse the SAML ones)
from test_saas_saml import idp_rsa, sso as saml_sso  # noqa: F401

ISS, AUD = "https://idp.example.com", "dashboard-client"
JWKS_URL = ISS + "/.well-known/jwks.json"
BASE = "/v1/tenants/acme/scim/v2"


@pytest.fixture()
def scim(acme, client):
    r = client.post("/v1/tenants/acme/integrations/scim/token", headers=acme.admin)
    assert r.status_code == 200, r.text
    tok = r.json()["token"]
    return {"Authorization": "Bearer " + tok, "Content-Type": "application/scim+json"}


def new_user(client, scim, name="ana@corp.example", **kw):
    r = client.post(BASE + "/Users", headers=scim, json={"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"], "userName": name,
                                                          "externalId": kw.pop("externalId", "ext-" + name), "displayName": "Ana", **kw})
    assert r.status_code == 201, r.text
    return r.json()


# ---- protocol -----------------------------------------------------------------------------------------------------------------

def test_auth_is_required_and_scoped_to_the_tenant(client, acme, globex, scim):
    assert client.get(BASE + "/Users").status_code == 401
    assert client.get(BASE + "/Users", headers={"Authorization": "Bearer scim_wrong"}).status_code == 401
    assert client.get(BASE + "/Users", headers=acme.admin).status_code == 401, "a normal admin token is not a SCIM credential"
    assert client.get("/v1/tenants/globex/scim/v2/Users", headers=scim).status_code == 401, "acme's SCIM token on another tenant"
    assert client.get(BASE + "/Users", headers=scim).status_code == 200


def test_scim_needs_the_enterprise_feature(client, globex):
    assert client.post("/v1/tenants/globex/integrations/scim/token", headers=globex.admin).status_code == 402
    assert client.get("/v1/tenants/globex/scim/v2/Users", headers={"Authorization": "Bearer scim_x"}).status_code == 401


def test_only_admins_manage_the_scim_token(client, acme):
    for role in ("viewer", "analyst", "ci"):
        assert client.post("/v1/tenants/acme/integrations/scim/token", headers=acme.tokens[role]).status_code == 403


def test_create_get_list_filter(client, scim):
    u = new_user(client, scim, "Ana@Corp.Example")
    assert u["userName"] == "ana@corp.example", "user names are case-insensitive"
    assert u["active"] is True and u["meta"]["resourceType"] == "User"
    assert client.get(f"{BASE}/Users/{u['id']}", headers=scim).json()["externalId"] == "ext-Ana@Corp.Example"
    new_user(client, scim, "bob@corp.example")
    lst = client.get(BASE + "/Users", headers=scim).json()
    assert lst["totalResults"] == 2 and len(lst["Resources"]) == 2
    f = client.get(BASE + "/Users", headers=scim, params={"filter": 'userName eq "BOB@corp.example"'}).json()
    assert f["totalResults"] == 1 and f["Resources"][0]["userName"] == "bob@corp.example"
    assert client.get(BASE + "/Users", headers=scim, params={"filter": 'externalId eq "nope"'}).json()["totalResults"] == 0
    assert client.get(BASE + "/Users", headers=scim, params={"filter": "userName co \"a\""}).status_code == 400
    page = client.get(BASE + "/Users", headers=scim, params={"count": 1, "startIndex": 2}).json()
    assert page["itemsPerPage"] == 1 and page["startIndex"] == 2 and page["totalResults"] == 2


def test_duplicate_user_name_is_a_409_uniqueness_error(client, scim):
    new_user(client, scim)
    r = client.post(BASE + "/Users", headers=scim, json={"userName": "ANA@corp.example"})
    assert r.status_code == 409 and r.json()["scimType"] == "uniqueness"


@pytest.mark.parametrize("body", [{}, {"userName": ""}, {"userName": 5}, {"userName": "a\u0000b"}, {"userName": "x" * 300},
                                  {"userName": "a@b", "active": "maybe"}, {"userName": "a@b", "externalId": 7}])
def test_invalid_users_are_400(client, scim, body):
    assert client.post(BASE + "/Users", headers=scim, json=body).status_code == 400


def test_patch_active_in_every_dialect(client, scim):
    u = new_user(client, scim)
    p = f"{BASE}/Users/{u['id']}"
    for body in ({"Operations": [{"op": "Replace", "path": "active", "value": "False"}]},          # Azure AD
                 {"Operations": [{"op": "replace", "value": {"active": False}}]},                    # Okta / no path
                 {"Operations": [{"op": "replace", "path": "active", "value": False}]}):
        client.put(p, headers=scim, json={"userName": u["userName"], "active": True})
        r = client.patch(p, headers=scim, json=body)
        assert r.status_code == 200 and r.json()["active"] is False, body
    assert client.patch(p, headers=scim, json={"Operations": [{"op": "replace", "path": "active", "value": "yes"}]}).status_code == 400
    assert client.patch(p, headers=scim, json={"Operations": []}).status_code == 400
    assert client.patch(p, headers=scim, json={"Operations": [{"op": "remove", "path": "active"}]}).status_code == 400
    # attributes this service does not store are accepted and ignored
    assert client.patch(p, headers=scim, json={"Operations": [{"op": "replace", "path": "emails[type eq \"work\"].value", "value": "x@y"}]}).status_code == 200


def test_put_replaces_and_rejects_a_name_collision(client, scim):
    a, b = new_user(client, scim, "a@x.example"), new_user(client, scim, "b@x.example")
    assert client.put(f"{BASE}/Users/{b['id']}", headers=scim, json={"userName": "a@x.example"}).status_code == 409
    r = client.put(f"{BASE}/Users/{b['id']}", headers=scim, json={"userName": "c@x.example", "displayName": "C"})
    assert r.status_code == 200 and r.json()["userName"] == "c@x.example" and a["id"] != b["id"]


def test_delete_and_unknown_ids(client, scim):
    u = new_user(client, scim)
    assert client.delete(f"{BASE}/Users/{u['id']}", headers=scim).status_code == 204
    assert client.get(f"{BASE}/Users/{u['id']}", headers=scim).status_code == 404
    assert client.delete(f"{BASE}/Users/{u['id']}", headers=scim).status_code == 404
    assert client.patch(f"{BASE}/Users/{u['id']}", headers=scim, json={"Operations": [{"op": "replace", "path": "active", "value": False}]}).status_code == 404


def test_users_are_tenant_isolated(client, acme, globex, scim):
    u = new_user(client, scim)
    g = client.post("/v1/tenants/globex/integrations/scim/token", headers=globex.admin)
    assert g.status_code == 402, "growth plan has no SCIM"
    # even with a valid SCIM token for ANOTHER enterprise tenant the user id is not reachable
    from saas_util import Tenant
    other = Tenant(client, "initech", "enterprise")
    t2 = client.post("/v1/tenants/initech/integrations/scim/token", headers=other.admin).json()["token"]
    h2 = {"Authorization": "Bearer " + t2}
    assert client.get(f"/v1/tenants/initech/scim/v2/Users/{u['id']}", headers=h2).status_code == 404
    assert client.get("/v1/tenants/initech/scim/v2/Users", headers=h2).json()["totalResults"] == 0


def test_token_rotation_invalidates_the_old_token(client, acme, scim):
    new = client.post("/v1/tenants/acme/integrations/scim/token", headers=acme.admin).json()["token"]
    assert client.get(BASE + "/Users", headers=scim).status_code == 401
    assert client.get(BASE + "/Users", headers={"Authorization": "Bearer " + new}).status_code == 200


def test_the_scim_token_digest_is_not_exposed_in_settings(client, acme, scim):
    s = client.get("/v1/tenants/acme/settings", headers=acme.tokens["viewer"]).json()
    assert "scim" not in s
    st = client.get("/v1/tenants/acme/integrations/scim", headers=acme.admin).json()
    assert st["enabled"] is True and "token" not in st and "token_hash" not in st


def test_discovery_endpoints(client, scim):
    assert client.get(BASE + "/ServiceProviderConfig", headers=scim).json()["bulk"]["supported"] is False
    assert client.get(BASE + "/ResourceTypes", headers=scim).json()["totalResults"] == 1


def test_oversized_and_malformed_bodies(client, scim):
    assert client.post(BASE + "/Users", headers=scim, content=b"{not json").status_code == 400
    assert client.post(BASE + "/Users", headers=scim, content=b"[]").status_code == 400
    assert client.post(BASE + "/Users", headers=scim, content=b"x" * (300 * 1024)).status_code == 413


def test_provisioning_is_audited(client, acme, scim):
    u = new_user(client, scim)
    client.patch(f"{BASE}/Users/{u['id']}", headers=scim, json={"Operations": [{"op": "replace", "path": "active", "value": False}]})
    actions = [a["action"] for a in client.get("/v1/tenants/acme/audit", headers=acme.admin).json()]
    assert "scim.user.create" in actions and "scim.user.deactivate" in actions and "integration.scim.token" in actions


# ---- effect on SAML login ------------------------------------------------------------------------------------------------------

@pytest.fixture()
def saml_flow(client, saml_sso, idp_rsa):
    return Flow(client, idp_rsa)


def test_with_scim_on_an_unprovisioned_user_cannot_log_in_by_saml(client, scim, saml_flow):
    assert saml_flow.login().status_code == 403
    new_user(client, scim)
    assert saml_flow.login().status_code == 303


def test_deactivating_a_user_kills_the_saml_session_on_the_next_request(client, scim, saml_flow):
    u = new_user(client, scim)
    tok = token_of(saml_flow.login())
    assert client.get("/v1/tenants/acme/me", headers=bearer(tok)).status_code == 200
    client.patch(f"{BASE}/Users/{u['id']}", headers=scim, json={"Operations": [{"op": "replace", "path": "active", "value": False}]})
    assert client.get("/v1/tenants/acme/me", headers=bearer(tok)).status_code in (401, 403)
    assert saml_flow.login().status_code == 403, "and they cannot come back in"
    client.patch(f"{BASE}/Users/{u['id']}", headers=scim, json={"Operations": [{"op": "replace", "path": "active", "value": True}]})
    assert client.get("/v1/tenants/acme/me", headers=bearer(tok)).status_code in (401, 403), "the old session stays dead after re-activation"
    assert saml_flow.login().status_code == 303


def test_deleting_a_user_kills_the_session_too(client, scim, saml_flow):
    u = new_user(client, scim)
    tok = token_of(saml_flow.login())
    client.delete(f"{BASE}/Users/{u['id']}", headers=scim)
    assert client.get("/v1/tenants/acme/me", headers=bearer(tok)).status_code in (401, 403)


def test_an_email_reassigned_to_someone_else_does_not_inherit_access(client, scim, saml_flow):
    new_user(client, scim)
    assert saml_flow.login(name_id="ana@corp.example").status_code == 303        # pins the subject
    other = saml_flow.login(name_id="ana-new@corp.example", email="ana@corp.example")      # same e-mail, different IdP subject
    assert other.status_code == 403


def test_disabling_scim_returns_to_just_in_time_admission(client, acme, scim, saml_flow):
    assert saml_flow.login().status_code == 403
    client.delete("/v1/tenants/acme/integrations/scim", headers=acme.admin)
    assert client.get(BASE + "/Users", headers=scim).status_code == 401
    assert saml_flow.login().status_code == 303


# ---- effect on OIDC ------------------------------------------------------------------------------------------------------------

@pytest.fixture()
def oidc_idp(monkeypatch):
    import json
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())), "kid": "k1", "use": "sig", "alg": "RS256"}
    monkeypatch.setattr(oidc, "_fetch_jwks", lambda url: {"k1": jwk})
    oidc.reset_cache()

    def sign(**over):
        now = int(time.time())
        c = {"iss": ISS, "aud": AUD, "sub": "idp-user-1", "email": "ana@corp.example", "groups": ["sg-analysts"], "iat": now, "exp": now + 600, **over}
        return jwt.encode(c, key, algorithm="RS256", headers={"kid": "k1"})
    return sign


def test_oidc_deprovisioning_is_immediate_even_though_the_id_token_is_still_valid(client, acme, oidc_idp):
    client.put("/v1/tenants/acme/integrations/oidc", headers=acme.admin, json={
        "issuer": ISS, "audience": AUD, "jwks_url": JWKS_URL, "role_map": {"sg-analysts": "analyst"}})
    token = oidc_idp()
    assert client.get("/v1/tenants/acme/me", headers=bearer(token)).status_code == 200, "JIT before SCIM"
    scim_tok = client.post("/v1/tenants/acme/integrations/scim/token", headers=acme.admin).json()["token"]
    h = {"Authorization": "Bearer " + scim_tok}
    assert client.get("/v1/tenants/acme/me", headers=bearer(token)).status_code in (401, 403), "SCIM on: not provisioned yet"
    u = client.post(BASE + "/Users", headers=h, json={"userName": "ana@corp.example"}).json()
    assert client.get("/v1/tenants/acme/me", headers=bearer(token)).status_code == 200
    # a stolen or leftover token for the same e-mail but another subject is refused (subject pinned at first login)
    assert client.get("/v1/tenants/acme/me", headers=bearer(oidc_idp(sub="someone-else"))).status_code in (401, 403)
    client.patch(f"{BASE}/Users/{u['id']}", headers=h, json={"Operations": [{"op": "replace", "path": "active", "value": False}]})
    assert client.get("/v1/tenants/acme/me", headers=bearer(token)).status_code in (401, 403), "valid, unexpired ID token — still refused"
