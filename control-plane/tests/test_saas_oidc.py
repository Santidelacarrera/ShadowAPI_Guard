"""Single sign-on: OpenID Connect ID tokens as credentials — strict validation, role mapping, tenant isolation."""
import base64
import json
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from app.saas import oidc
from saas_util import Tenant, event

ISS, AUD = "https://idp.example.com", "dashboard-client"
JWKS_URL = ISS + "/.well-known/jwks.json"


def _jwk(public_key, kid, alg):
    d = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(public_key) if alg == "RS256" else jwt.algorithms.ECAlgorithm.to_jwk(public_key))
    return {**d, "kid": kid, "use": "sig", "alg": alg}


@pytest.fixture(scope="module")
def keys():
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ec_key = ec.generate_private_key(ec.SECP256R1())
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return {"rsa": rsa_key, "ec": ec_key, "other": other}


@pytest.fixture()
def idp(keys, monkeypatch):
    """A fake IdP: serves a JWKS (counting fetches) and signs tokens."""
    state = {"fetches": 0, "keys": {"k-rsa": _jwk(keys["rsa"].public_key(), "k-rsa", "RS256"), "k-ec": _jwk(keys["ec"].public_key(), "k-ec", "ES256")},
             "down": False}

    def fetch(url):
        assert url == JWKS_URL, "the server must only ever fetch the configured JWKS URL"
        state["fetches"] += 1
        if state["down"]:
            raise RuntimeError("idp down")
        return dict(state["keys"])

    monkeypatch.setattr(oidc, "_fetch_jwks", fetch)
    oidc.reset_cache()

    def sign(claims=None, alg="RS256", kid="k-rsa", key=None, headers=None, **over):
        now = int(time.time())
        c = {"iss": ISS, "aud": AUD, "sub": "user-1", "email": "ana@corp.example", "groups": ["sg-analysts"], "iat": now, "exp": now + 600, **(claims or {}), **over}
        k = key or (keys["rsa"] if alg == "RS256" else keys["ec"])
        return jwt.encode(c, k, algorithm=alg, headers={"kid": kid, **(headers or {})})

    state["sign"] = sign
    return state


@pytest.fixture()
def sso(acme, client, idp):
    r = client.put("/v1/tenants/acme/integrations/oidc", headers=acme.admin, json={
        "issuer": ISS, "audience": AUD, "jwks_url": JWKS_URL, "role_claim": "groups",
        "role_map": {"sg-viewers": "viewer", "sg-analysts": "analyst", "sg-admins": "admin"}})
    assert r.status_code == 200, r.text
    return acme


def bearer(t):
    return {"Authorization": "Bearer " + t}


def status(client, token, path="/v1/tenants/acme/inventory", method="GET", **kw):
    return client.request(method, path, headers=bearer(token), **kw).status_code


def test_valid_token_grants_the_mapped_role(client, sso, idp):
    me = client.get("/v1/tenants/acme/me", headers=bearer(idp["sign"]())).json()
    assert me["role"] == "analyst" and me["tenant_id"] == "acme"
    assert status(client, idp["sign"]()) == 200
    assert status(client, idp["sign"](), "/v1/tenants/acme/inventory/accepted", "POST", json={"route": "/x"}) == 201, "analyst may triage"
    assert status(client, idp["sign"](), "/v1/tenants/acme/tokens") == 403, "but not administer"
    admin = idp["sign"](groups=["sg-admins"])
    assert status(client, admin, "/v1/tenants/acme/tokens") == 200


def test_es256_is_supported(client, sso, idp):
    assert status(client, idp["sign"](alg="ES256", kid="k-ec", groups=["sg-viewers"])) == 200


def test_the_most_privileged_mapped_group_wins_and_unmapped_ones_are_ignored(client, sso, idp):
    t = idp["sign"](groups=["random-group", "sg-viewers", "sg-admins"])
    assert client.get("/v1/tenants/acme/me", headers=bearer(t)).json()["role"] == "admin"
    t = idp["sign"](groups="sg-viewers")        # some IdPs send a single string
    assert client.get("/v1/tenants/acme/me", headers=bearer(t)).json()["role"] == "viewer"


def test_an_authenticated_user_without_a_mapped_group_gets_nothing(client, sso, idp):
    assert status(client, idp["sign"](groups=["everyone"])) == 403
    assert status(client, idp["sign"](groups=[])) == 403
    assert status(client, idp["sign"](groups=None)) == 403
    # default_role is an explicit opt-in
    client.put("/v1/tenants/acme/integrations/oidc", headers=sso.admin, json={
        "issuer": ISS, "audience": AUD, "jwks_url": JWKS_URL, "role_map": {"sg-admins": "admin"}, "default_role": "viewer"})
    assert client.get("/v1/tenants/acme/me", headers=bearer(idp["sign"](groups=["everyone"]))).json()["role"] == "viewer"


@pytest.mark.parametrize("name,mutate", [
    ("wrong audience", lambda s: s(aud="another-app")),
    ("audience list without ours", lambda s: s(aud=["a", "b"])),
    ("wrong issuer", lambda s: s(iss="https://evil.example.com")),
    ("expired", lambda s: s(exp=int(time.time()) - 3600)),
    ("not yet valid", lambda s: s(nbf=int(time.time()) + 3600)),
    ("no expiry", lambda s: s(claims={"exp": None})),
    ("no subject", lambda s: s(claims={"sub": None})),
    ("unknown kid", lambda s: s(kid="k-unknown")),
])
def test_invalid_tokens_are_refused(client, sso, idp, name, mutate):
    try:
        token = mutate(idp["sign"])
    except Exception:       # PyJWT refuses to encode some of these; craft them by hand
        pytest.skip("not encodable")
    assert status(client, token) in (401, 403), name


def test_audience_list_containing_ours_is_accepted(client, sso, idp):
    assert status(client, idp["sign"](aud=["other", AUD])) == 200


def test_a_token_signed_by_a_foreign_key_is_refused(client, sso, idp, keys):
    assert status(client, idp["sign"](key=keys["other"])) in (401, 403), "valid shape, wrong signature"


def _b64(d):
    return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()


def test_alg_none_is_refused_before_any_key_is_fetched(client, sso, idp):
    now = int(time.time())
    token = _b64({"alg": "none", "typ": "JWT", "kid": "k-rsa"}) + "." + _b64({"iss": ISS, "aud": AUD, "sub": "x", "exp": now + 600, "groups": ["sg-admins"]}) + "."
    assert status(client, token) in (401, 403)
    assert idp["fetches"] == 0


def test_hs256_key_confusion_attack_is_refused(client, sso, idp, keys):
    """Sign with the PUBLIC key as an HMAC secret: the attack that fools servers which trust the token's `alg`."""
    pub_pem = keys["rsa"].public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    now = int(time.time())
    header = _b64({"alg": "HS256", "typ": "JWT", "kid": "k-rsa"})
    body = _b64({"iss": ISS, "aud": AUD, "sub": "x", "exp": now + 600, "groups": ["sg-admins"]})
    import hashlib
    import hmac
    sig = base64.urlsafe_b64encode(hmac.new(pub_pem, f"{header}.{body}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    assert status(client, f"{header}.{body}.{sig}") in (401, 403)
    assert idp["fetches"] == 0, "refused on the header alone"


def test_malformed_and_oversized_tokens(client, sso, idp):
    for t in ("eyJ.abc", "eyJhbGciOiJSUzI1NiJ9.e30.", "eyJ" + "A" * 9000 + ".b.c", "eyJhbGciOiJSUzI1NiJ9..sig"):
        assert status(client, t) in (401, 403)
    assert idp["fetches"] == 0


def test_a_token_is_only_valid_for_the_tenant_configured_for_that_idp(client, sso, idp, globex):
    token = idp["sign"](groups=["sg-admins"])
    assert status(client, token, "/v1/tenants/globex/inventory") in (401, 403), "globex has no SSO configured"
    other = Tenant(client, "initech", "enterprise")
    client.put("/v1/tenants/initech/integrations/oidc", headers=other.admin, json={
        "issuer": "https://idp.initech.example", "audience": "initech-app", "jwks_url": "https://idp.initech.example/jwks",
        "role_map": {"sg-admins": "admin"}})
    assert status(client, token, "/v1/tenants/initech/inventory") in (401, 403), "acme's IdP cannot sign in to initech"


def test_jwks_is_cached_and_refresh_is_rate_limited(client, sso, idp):
    for _ in range(5):
        assert status(client, idp["sign"]()) == 200
    assert idp["fetches"] == 1, "one fetch serves many requests"
    for _ in range(5):          # a flood of unknown kids must not become a flood of fetches towards the IdP
        assert status(client, idp["sign"](kid="k-attacker")) in (401, 403)
    assert idp["fetches"] <= 2


def test_key_rotation_is_picked_up_after_a_refresh_window(client, sso, idp, keys, monkeypatch):
    assert status(client, idp["sign"]()) == 200
    new = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    idp["keys"]["k-new"] = _jwk(new.public_key(), "k-new", "RS256")
    monkeypatch.setattr(oidc, "JWKS_MIN_REFRESH", 0)
    assert status(client, idp["sign"](kid="k-new", key=new)) == 200, "an unknown kid triggers one refresh"


def test_idp_outage_fails_closed_but_cached_keys_keep_working(client, sso, idp):
    assert status(client, idp["sign"]()) == 200
    idp["down"] = True
    assert status(client, idp["sign"]()) == 200, "known keys stay usable from the cache"
    oidc.reset_cache()
    assert status(client, idp["sign"]()) in (401, 403), "with nothing cached and the IdP down: closed"


def test_sso_requires_the_plan_and_a_configuration(client, globex, idp):
    assert client.put("/v1/tenants/globex/integrations/oidc", headers=globex.admin, json={
        "issuer": ISS, "audience": AUD, "jwks_url": JWKS_URL, "role_map": {"g": "admin"}}).status_code == 402
    assert status(client, idp["sign"](), "/v1/tenants/globex/inventory") in (401, 403)


@pytest.mark.parametrize("patch", [
    {"issuer": "http://idp.example.com"}, {"issuer": "https://u:p@idp.example.com"}, {"jwks_url": "https://evil.example.net/jwks"},
    {"jwks_url": "http://idp.example.com/jwks"}, {"audience": ""}, {"role_map": {}}, {"role_map": {"g": "ci"}}, {"role_map": {"g": "root"}},
    {"default_role": "superuser"}, {"role_claim": ""},
])
def test_configuration_is_validated(client, acme, idp, patch):
    body = {"issuer": ISS, "audience": AUD, "jwks_url": JWKS_URL, "role_map": {"g": "viewer"}, **patch}
    assert client.put("/v1/tenants/acme/integrations/oidc", headers=acme.admin, json=body).status_code == 422


def test_plain_http_is_refused_unless_the_dev_only_loopback_switch_is_on(client, acme, monkeypatch):
    body = {"issuer": "http://127.0.0.1:9", "audience": AUD, "jwks_url": "http://127.0.0.1:9/jwks", "role_map": {"g": "viewer"}}
    assert client.put("/v1/tenants/acme/integrations/oidc", headers=acme.admin, json=body).status_code == 422
    monkeypatch.setenv("OIDC_ALLOW_INSECURE_LOOPBACK", "true")
    assert client.put("/v1/tenants/acme/integrations/oidc", headers=acme.admin, json=body).status_code == 200
    remote = {**body, "issuer": "http://idp.example.com", "jwks_url": "http://idp.example.com/jwks"}
    assert client.put("/v1/tenants/acme/integrations/oidc", headers=acme.admin, json=remote).status_code == 422, "the switch only ever covers loopback"


def test_only_admins_configure_sso_and_the_mapping_is_not_shown_to_viewers(client, sso):
    assert client.put("/v1/tenants/acme/integrations/oidc", headers=sso.tokens["analyst"], json={}).status_code in (403, 422)
    assert client.get("/v1/tenants/acme/integrations/oidc", headers=sso.tokens["viewer"]).status_code == 403
    assert "oidc" not in client.get("/v1/tenants/acme/settings", headers=sso.tokens["viewer"]).json()
    assert client.get("/v1/tenants/acme/integrations/oidc", headers=sso.admin).json()["role_map"]["sg-admins"] == "admin"


def test_public_config_exposes_only_issuer_and_client_id(client, sso):
    r = client.get("/v1/auth/oidc/config", params={"tenant": "acme"})
    assert r.status_code == 200 and r.json() == {"issuer": ISS, "client_id": AUD}
    assert "role_map" not in r.text and "jwks" not in r.text
    for t in ("ghost", "globex"):
        assert client.get("/v1/auth/oidc/config", params={"tenant": t}).status_code == 404
    assert client.get("/v1/auth/oidc/config", params={"tenant": "../x"}).status_code == 422


def test_removing_sso_revokes_every_session_at_once(client, sso, idp):
    assert status(client, idp["sign"]()) == 200
    assert client.delete("/v1/tenants/acme/integrations/oidc", headers=sso.admin).status_code == 200
    assert status(client, idp["sign"]()) in (401, 403)
    assert client.get("/v1/auth/oidc/config", params={"tenant": "acme"}).status_code == 404


def test_actions_are_audited_with_the_sso_identity(client, sso, idp):
    token = idp["sign"](groups=["sg-admins"], email="boss@corp.example")
    client.post("/v1/tenants/acme/tokens", headers=bearer(token), json={"role": "viewer", "label": "via-sso"})
    audit = client.get("/v1/tenants/acme/audit", headers=sso.admin).json()
    assert any(a["action"] == "token.create" and a["actor"] == "oidc:boss@corp.example" for a in audit)
    assert "eyJ" not in json.dumps(audit), "tokens are never written to the audit log"


def test_existing_credentials_still_work_alongside_sso(client, sso, idp):
    assert status(client, sso.admin["Authorization"].split()[1]) == 200
    assert client.get("/v1/tenants/acme/inventory", headers=sso.agent).status_code == 403
    assert sso.send([event("acme", "agent-1")]).status_code == 202


def test_disabled_configuration_rejects_tokens(client, sso, idp):
    client.put("/v1/tenants/acme/integrations/oidc", headers=sso.admin, json={
        "issuer": ISS, "audience": AUD, "jwks_url": JWKS_URL, "role_map": {"sg-admins": "admin"}, "enabled": False})
    assert status(client, idp["sign"](groups=["sg-admins"])) in (401, 403)
