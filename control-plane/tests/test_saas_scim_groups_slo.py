"""SCIM Groups as the source of roles, and SAML single logout (IdP-initiated and SP-initiated)."""
import base64
import time
import zlib
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, quote, urlparse

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

import saml_util as su
from app import db
from app.saas import models, oidc
from test_saas_saml import Flow, bearer, cfg_body, token_of
from test_saas_saml import idp_rsa  # noqa: F401  (pytest fixture)
from test_saas_saml import stranger  # noqa: F401  (pytest fixture)
from test_saas_scim import AUD, BASE, ISS, JWKS_URL, new_user, scim  # noqa: F401  (scim is a pytest fixture)

SLO = "https://api.shadow.example/v1/auth/saml/acme/slo"
IDP_SLO = "https://idp.example.com/slo"
G = BASE + "/Groups"


def mkgroup(client, scim, name, members=()):
    r = client.post(G, headers=scim, json={"displayName": name, "members": [{"value": m} for m in members]})
    assert r.status_code == 201, r.text
    return r.json()


def set_roles(client, acme, mapping):
    r = client.put("/v1/tenants/acme/integrations/scim/group-roles", headers=acme.admin, json={"role_map": mapping})
    assert r.status_code == 200, r.text


def role_of(client, token):
    r = client.get("/v1/tenants/acme/me", headers=bearer(token))
    return r.json()["role"] if r.status_code == 200 else r.status_code


# ---- SCIM Groups protocol ---------------------------------------------------------------------------------------------------------

def test_group_lifecycle_and_membership_dialects(client, scim):
    a, b = new_user(client, scim, "a@x.example"), new_user(client, scim, "b@x.example")
    g = mkgroup(client, scim, "eng", [a["id"]])
    gp = f"{G}/{g['id']}"
    assert [m["value"] for m in client.get(gp, headers=scim).json()["members"]] == [a["id"]]
    # Okta: add with a list value
    r = client.patch(gp, headers=scim, json={"Operations": [{"op": "add", "path": "members", "value": [{"value": b["id"]}]}]})
    assert r.status_code == 200 and len(r.json()["members"]) == 2
    # Azure: remove one member by filter path
    r = client.patch(gp, headers=scim, json={"Operations": [{"op": "Remove", "path": f'members[value eq "{a["id"]}"]'}]})
    assert [m["value"] for m in r.json()["members"]] == [b["id"]]
    # replace, rename, then remove all
    r = client.patch(gp, headers=scim, json={"Operations": [{"op": "replace", "path": "members", "value": [{"value": a["id"]}]},
                                                             {"op": "replace", "path": "displayName", "value": "engineering"}]})
    assert r.json()["displayName"] == "engineering" and [m["value"] for m in r.json()["members"]] == [a["id"]]
    assert client.patch(gp, headers=scim, json={"Operations": [{"op": "remove", "path": "members"}]}).json()["members"] == []
    assert client.get(G, headers=scim, params={"filter": 'displayName eq "engineering"'}).json()["totalResults"] == 1
    assert client.delete(gp, headers=scim).status_code == 204
    assert client.get(gp, headers=scim).status_code == 404


def test_group_validation_and_isolation(client, scim):
    assert client.post(G, headers=scim, json={"displayName": ""}).status_code == 400
    assert client.post(G, headers=scim, json={"displayName": "g", "members": [{"value": "nobody"}]}).status_code == 400, "members must exist"
    mkgroup(client, scim, "dup")
    assert client.post(G, headers=scim, json={"displayName": "dup"}).status_code == 409
    assert client.get(G, headers=scim, params={"filter": 'displayName co "d"'}).status_code == 400
    # a user of another tenant cannot be added
    from saas_util import Tenant
    other = Tenant(client, "initech", "enterprise")
    t2 = {"Authorization": "Bearer " + client.post("/v1/tenants/initech/integrations/scim/token", headers=other.admin).json()["token"]}
    foreign = client.post("/v1/tenants/initech/scim/v2/Users", headers=t2, json={"userName": "z@y.example"}).json()["id"]
    assert client.post(G, headers=scim, json={"displayName": "x", "members": [{"value": foreign}]}).status_code == 400
    assert client.get("/v1/tenants/initech/scim/v2/Groups", headers=t2).json()["totalResults"] == 0


def test_deleting_a_user_removes_the_membership(client, scim):
    u = new_user(client, scim)
    g = mkgroup(client, scim, "ops", [u["id"]])
    client.delete(f"{BASE}/Users/{u['id']}", headers=scim)
    assert client.get(f"{G}/{g['id']}", headers=scim).json()["members"] == []


# ---- groups decide roles ----------------------------------------------------------------------------------------------------------

@pytest.fixture()
def saml_flow(client, acme, idp_rsa):  # noqa: F811
    assert client.put("/v1/tenants/acme/integrations/saml", headers=acme.admin, json=cfg_body(idp_rsa[1], slo_url=SLO, idp_slo_url=IDP_SLO)).status_code == 200
    return Flow(client, idp_rsa)


def test_role_mapping_needs_scim_and_rejects_ci(client, acme):
    assert client.put("/v1/tenants/acme/integrations/scim/group-roles", headers=acme.admin, json={"role_map": {"g": "viewer"}}).status_code == 409
    client.post("/v1/tenants/acme/integrations/scim/token", headers=acme.admin)
    for bad in ({"g": "ci"}, {"g": "root"}, {"": "viewer"}):
        assert client.put("/v1/tenants/acme/integrations/scim/group-roles", headers=acme.admin, json={"role_map": bad}).status_code == 422
    assert client.put("/v1/tenants/acme/integrations/scim/group-roles", headers=acme.tokens["analyst"], json={"role_map": {}}).status_code == 403


def test_scim_groups_override_the_idp_claim_in_saml(client, acme, scim, saml_flow):
    u = new_user(client, scim)
    set_roles(client, acme, {"sec-admins": "admin", "sec-viewers": "viewer"})
    assert saml_flow.login(groups=("sg-admins",)).status_code == 403, "the claim says admin but no SCIM group is mapped: nothing"
    viewers = mkgroup(client, scim, "sec-viewers", [u["id"]])
    tok = token_of(saml_flow.login(groups=("sg-admins",)))
    assert role_of(client, tok) == "viewer", "the SCIM group wins over the more privileged claim"
    # promote through SCIM: effective on the very next request, no new login
    admins = mkgroup(client, scim, "sec-admins", [u["id"]])
    assert role_of(client, tok) == "admin"
    client.patch(f"{G}/{admins['id']}", headers=scim, json={"Operations": [{"op": "remove", "path": f'members[value eq "{u["id"]}"]'}]})
    assert role_of(client, tok) == "viewer"
    client.delete(f"{G}/{viewers['id']}", headers=scim)
    assert role_of(client, tok) in (401, 403), "no mapped group left: no access"


def test_rotating_the_scim_token_keeps_the_role_mapping(client, acme, scim):
    set_roles(client, acme, {"g": "viewer"})
    client.post("/v1/tenants/acme/integrations/scim/token", headers=acme.admin)
    assert client.get("/v1/tenants/acme/integrations/scim", headers=acme.admin).json()["group_roles"] == {"g": "viewer"}


@pytest.fixture()
def oidc_token(monkeypatch):
    import json
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk = {**json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(key.public_key())), "kid": "k1", "use": "sig", "alg": "RS256"}
    monkeypatch.setattr(oidc, "_fetch_jwks", lambda url: {"k1": jwk})
    oidc.reset_cache()

    def sign(**over):
        now = int(time.time())
        c = {"iss": ISS, "aud": AUD, "sub": "idp-1", "email": "ana@corp.example", "iat": now, "exp": now + 600, **over}
        return jwt.encode(c, key, algorithm="RS256", headers={"kid": "k1"})
    return sign


def test_scim_groups_decide_the_role_for_oidc_even_without_a_group_claim(client, acme, scim, oidc_token):
    client.put("/v1/tenants/acme/integrations/oidc", headers=acme.admin, json={"issuer": ISS, "audience": AUD, "jwks_url": JWKS_URL,
                                                                               "role_map": {"sg-analysts": "analyst"}})
    u = new_user(client, scim)
    set_roles(client, acme, {"platform": "analyst"})
    token = oidc_token()      # no groups claim at all
    assert role_of(client, token) in (401, 403)
    mkgroup(client, scim, "platform", [u["id"]])
    assert role_of(client, token) == "analyst"


# ---- SAML single logout ----------------------------------------------------------------------------------------------------------

def post_slo(client, b64, tenant="acme"):
    return client.post(f"/v1/auth/saml/{tenant}/slo", content="SAMLRequest=" + quote(b64, safe="") + "&RelayState=abc",
                       headers={"Content-Type": "application/x-www-form-urlencoded"}, follow_redirects=False)


def test_idp_initiated_logout_ends_every_session_of_that_subject(client, saml_flow, idp_rsa):  # noqa: F811
    t1, t2 = token_of(saml_flow.login()), token_of(saml_flow.login())
    other = token_of(saml_flow.login(name_id="bob@corp.example", email="bob@corp.example"))
    r = post_slo(client, su.logout_request_b64(*idp_rsa))
    assert r.status_code == 302 and r.headers["location"].startswith(IDP_SLO + "?SAMLResponse="), r.text
    q = parse_qs(urlparse(r.headers["location"]).query)
    assert b"status:Success" in zlib.decompress(base64.b64decode(q["SAMLResponse"][0]), -15) and q["RelayState"] == ["abc"]
    assert role_of(client, t1) in (401, 403) and role_of(client, t2) in (401, 403)
    assert role_of(client, other) == "analyst", "other users are untouched"


@pytest.mark.parametrize("opts,why", [
    ({"sign": False}, "unsigned"), ({"issuer": "https://evil.example/m"}, "wrong issuer"),
    ({"destination": "https://evil.example/slo"}, "wrong destination"), ({"issued_offset": -3600}, "stale"),
    ({"issued_offset": 3600}, "from the future"),
])
def test_forged_or_stale_logout_requests_are_refused(client, saml_flow, idp_rsa, opts, why):  # noqa: F811
    tok = token_of(saml_flow.login())
    assert post_slo(client, su.logout_request_b64(*idp_rsa, **opts)).status_code == 401, why
    assert role_of(client, tok) == "analyst", "the session survived the forged request"


def test_a_logout_request_signed_by_a_foreign_key_is_refused(client, saml_flow, idp_rsa, stranger):  # noqa: F811
    tok = token_of(saml_flow.login())
    assert post_slo(client, su.logout_request_b64(*idp_rsa, key=stranger[0], cert=stranger[1])).status_code == 401
    assert role_of(client, tok) == "analyst"


def test_a_logout_request_cannot_be_replayed_and_garbage_is_not_a_5xx(client, saml_flow, idp_rsa):  # noqa: F811
    b64 = su.logout_request_b64(*idp_rsa)
    assert post_slo(client, b64).status_code == 302
    assert post_slo(client, b64).status_code == 401
    for junk in ("", "!!!", base64.b64encode(b"<a/>").decode(), base64.b64encode(b"x" * 300_000).decode()):
        assert post_slo(client, junk).status_code in (400, 401, 413)
    assert client.post("/v1/auth/saml/acme/slo", json={}).status_code == 415


def test_slo_is_off_unless_configured(client, acme, idp_rsa):  # noqa: F811
    client.put("/v1/tenants/acme/integrations/saml", headers=acme.admin, json=cfg_body(idp_rsa[1]))
    assert post_slo(client, su.logout_request_b64(*idp_rsa)).status_code == 404


def test_sp_initiated_logout_returns_the_idp_logout_url(client, saml_flow):
    tok = token_of(saml_flow.login())
    r = client.post("/v1/auth/logout", headers=bearer(tok)).json()
    assert r["ok"] and r["idp_logout_url"].startswith(IDP_SLO + "?SAMLRequest=")
    xml = zlib.decompress(base64.b64decode(parse_qs(urlparse(r["idp_logout_url"]).query)["SAMLRequest"][0]), -15)
    assert b"ana@corp.example" in xml and b"LogoutRequest" in xml
    assert role_of(client, tok) in (401, 403)
    with db.get_engine().connect() as c:
        assert c.execute(models.sso_sessions.select().where(models.sso_sessions.c.revoked_at.is_(None))).first() is None


def test_slo_config_validation(client, acme, idp_rsa):  # noqa: F811
    for over in ({"slo_url": "http://x/slo"}, {"idp_slo_url": "javascript:1"}):
        assert client.put("/v1/tenants/acme/integrations/saml", headers=acme.admin, json=cfg_body(idp_rsa[1], **over)).status_code == 422
