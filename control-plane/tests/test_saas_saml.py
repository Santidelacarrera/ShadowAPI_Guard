"""SAML 2.0 SSO: the happy path, tenant isolation, sessions — and the XML-signature attack catalogue."""
import base64
import re
import zlib
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import pytest
from lxml import etree

import saml_util as su
from saml_util import ACS, IDP, NS_A, NS_D, NS_P, RETURN_URL, SP, SSO_URL
from app import db
from app.saas import directory, models, saml


@pytest.fixture(scope="module")
def idp_rsa():
    return su.make_identity("rsa")


@pytest.fixture(scope="module")
def idp_ec():
    return su.make_identity("ec")


@pytest.fixture(scope="module")
def stranger():
    return su.make_identity("rsa", "evil.example.com")


def cfg_body(cert, **over):
    return {"idp_entity_id": IDP, "sso_url": SSO_URL, "idp_certs": [cert], "sp_entity_id": SP, "acs_url": ACS,
            "role_attribute": "groups", "role_map": {"sg-viewers": "viewer", "sg-analysts": "analyst", "sg-admins": "admin"},
            "return_url": RETURN_URL, **over}


@pytest.fixture()
def sso(acme, client, idp_rsa):
    r = client.put("/v1/tenants/acme/integrations/saml", headers=acme.admin, json=cfg_body(idp_rsa[1]))
    assert r.status_code == 200, r.text
    return acme


class Flow:
    """Drives the browser side: start a login (gets a real request id), then post whatever the 'IdP' returns."""

    def __init__(self, client, idp, tenant="acme"):
        self.client, self.idp, self.tenant = client, idp, tenant

    def start(self) -> str:
        r = self.client.get(f"/v1/auth/saml/{self.tenant}/login", follow_redirects=False)
        assert r.status_code == 302, r.text
        q = parse_qs(urlparse(r.headers["location"]).query)
        xml = zlib.decompress(base64.b64decode(q["SAMLRequest"][0]), -15)
        rid = re.search(rb'ID="([^"]+)"', xml).group(1).decode()
        assert q["RelayState"][0] == rid
        return rid

    def post(self, b64: str, tenant: str | None = None):
        return self.client.post(f"/v1/auth/saml/{tenant or self.tenant}/acs", content="SAMLResponse=" + __import__("urllib.parse").parse.quote(b64, safe=""),
                                headers={"Content-Type": "application/x-www-form-urlencoded"}, follow_redirects=False)

    def login(self, request_id: str | None = None, **kw):
        rid = request_id or self.start()
        key, cert = self.idp
        return self.post(su.response_b64(key, cert, request_id=rid, **kw))


def token_of(resp) -> str:
    assert resp.status_code == 303, (resp.status_code, resp.text)
    loc = resp.headers["location"]
    assert loc.startswith(RETURN_URL + "#"), loc
    return parse_qs(loc.split("#", 1)[1])["sso_token"][0]


def bearer(t):
    return {"Authorization": "Bearer " + t}


@pytest.fixture()
def flow(client, sso, idp_rsa):
    return Flow(client, idp_rsa)


# ---- happy paths -------------------------------------------------------------------------------------------------------------

def test_login_issues_a_session_with_the_mapped_role(client, flow):
    tok = token_of(flow.login())
    assert tok.startswith("sas_")
    me = client.get("/v1/tenants/acme/me", headers=bearer(tok)).json()
    assert me["role"] == "analyst" and me["tenant_id"] == "acme"
    assert client.get("/v1/tenants/acme/tokens", headers=bearer(tok)).status_code == 403, "analyst cannot administer"


def test_admin_group_and_most_privileged_group_win(client, flow):
    tok = token_of(flow.login(groups=("sg-viewers", "sg-admins", "unmapped")))
    assert client.get("/v1/tenants/acme/me", headers=bearer(tok)).json()["role"] == "admin"


def test_response_level_signature_only_is_accepted(client, flow):
    assert flow.login(sign="response").status_code == 303


def test_both_signed_is_accepted(client, flow):
    assert flow.login(sign="both").status_code == 303


def test_ecdsa_signed_assertions_are_accepted(client, acme, idp_ec):
    client.put("/v1/tenants/acme/integrations/saml", headers=acme.admin, json=cfg_body(idp_ec[1]))
    f = Flow(client, idp_ec)
    assert f.login(sig_alg="ecdsa-sha256").status_code == 303


def test_idp_key_rotation_with_two_pinned_certs(client, acme, idp_rsa, stranger):
    client.put("/v1/tenants/acme/integrations/saml", headers=acme.admin, json=cfg_body(idp_rsa[1], idp_certs=[idp_rsa[1], stranger[1]]))
    f = Flow(client, stranger)
    assert f.login().status_code == 303, "assertion signed with the second pinned certificate"


def test_login_start_redirects_to_the_idp_and_unknown_tenants_look_unconfigured(client, sso, acme):
    r = client.get("/v1/auth/saml/acme/login", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"].startswith(SSO_URL + "?SAMLRequest=")
    assert client.get("/v1/auth/saml/nope/login", follow_redirects=False).status_code == 404
    assert client.get("/v1/auth/saml/acme/metadata").status_code == 200
    assert SP in client.get("/v1/auth/saml/acme/metadata").text
    assert client.get("/v1/auth/sso/methods?tenant=acme").json()["saml"]["login_url"] == "/v1/auth/saml/acme/login"
    assert client.get("/v1/auth/sso/methods?tenant=nope").status_code == 404


# ---- tenant isolation and plan gating -----------------------------------------------------------------------------------------

def test_a_saml_session_is_only_valid_for_its_own_tenant(client, flow, globex):
    tok = token_of(flow.login())
    assert client.get("/v1/tenants/globex/me", headers=bearer(tok)).status_code in (401, 403)
    # and nobody can log in to another tenant with this tenant's IdP assertion
    assert client.get("/v1/auth/saml/globex/login", follow_redirects=False).status_code == 404


def test_saml_requires_the_sso_plan_feature(client, globex, idp_rsa):
    r = client.put("/v1/tenants/globex/integrations/saml", headers=globex.admin, json=cfg_body(idp_rsa[1]))
    assert r.status_code == 402


def test_only_admins_configure_saml(client, sso, idp_rsa):
    for role in ("viewer", "analyst", "ci"):
        assert client.put("/v1/tenants/acme/integrations/saml", headers=sso.tokens[role], json=cfg_body(idp_rsa[1])).status_code == 403
    assert client.get("/v1/tenants/acme/settings", headers=sso.tokens["viewer"]).json().get("saml") is None, "config is not for every viewer"


# ---- the attack catalogue ------------------------------------------------------------------------------------------------------

def test_unsigned_response_is_refused(client, flow):
    assert flow.login(sign="none", groups=("sg-admins",)).status_code == 401


def test_signature_by_a_foreign_key_is_refused(client, flow, stranger):
    assert flow.login(key=stranger[0], cert=stranger[1], groups=("sg-admins",)).status_code == 401


def test_the_certificate_inside_the_message_is_never_trusted(client, flow, stranger):
    """The attacker embeds their own cert in KeyInfo; only the pinned certificate counts."""
    r = flow.login(key=stranger[0], cert=stranger[1])
    assert r.status_code == 401


def test_tampering_after_signing_is_refused(client, flow, idp_rsa):
    rid = flow.start()
    tree = su.response_tree(*idp_rsa, request_id=rid, groups=("sg-viewers",))
    for v in tree.iter("{%s}AttributeValue" % NS_A):
        if v.text == "sg-viewers":
            v.text = "sg-admins"
    assert flow.post(su.encode(tree)).status_code == 401
    rid = flow.start()
    tree = su.response_tree(*idp_rsa, request_id=rid)
    tree.find(".//{%s}NameID" % NS_A).text = "ceo@corp.example"
    assert flow.post(su.encode(tree)).status_code == 401


def test_xsw_unsigned_evil_assertion_first_signed_original_hidden(client, flow, idp_rsa):
    """Signature wrapping: the signed assertion is moved under <Extensions>, an unsigned admin assertion takes its place."""
    rid = flow.start()
    good = su.response_tree(*idp_rsa, request_id=rid, groups=("sg-viewers",))
    original = good.find("{%s}Assertion" % NS_A)
    evil = su.clone(original)
    sig = evil.find("{%s}Signature" % NS_D)
    evil.remove(sig)
    for v in evil.iter("{%s}AttributeValue" % NS_A):
        if v.text == "sg-viewers":
            v.text = "sg-admins"
    evil.set("ID", "_evil")
    good.remove(original)
    ext = etree.SubElement(good, "{%s}Extensions" % NS_P)
    ext.append(original)
    good.append(evil)
    assert flow.post(su.encode(good)).status_code == 401


def test_xsw_two_assertions_are_refused(client, flow, idp_rsa):
    rid = flow.start()
    t = su.response_tree(*idp_rsa, request_id=rid, groups=("sg-viewers",))
    a = t.find("{%s}Assertion" % NS_A)
    evil = su.clone(a)
    evil.remove(evil.find("{%s}Signature" % NS_D))
    evil.set("ID", "_evil2")
    t.insert(list(t).index(a), evil)             # evil first, signed original second
    assert flow.post(su.encode(t)).status_code == 401


def test_xsw_signature_moved_into_a_decoy_object(client, flow, idp_rsa):
    rid = flow.start()
    t = su.response_tree(*idp_rsa, request_id=rid, groups=("sg-viewers",))
    a = t.find("{%s}Assertion" % NS_A)
    sig = a.find("{%s}Signature" % NS_D)
    a.remove(sig)
    obj = etree.SubElement(t, "{%s}Object" % NS_D)
    obj.append(sig)
    assert flow.post(su.encode(t)).status_code == 401


@pytest.mark.parametrize("sig,dig", [("rsa-sha1", "sha256"), ("rsa-sha256", "sha1"), ("rsa-sha1", "sha1")])
def test_sha1_signatures_and_digests_are_refused(client, flow, monkeypatch, sig, dig):
    from signxml import XMLSigner
    monkeypatch.setattr(XMLSigner, "check_deprecated_methods", lambda self: None)     # let the test IdP produce a legacy signature
    assert flow.login(sig_alg=sig, digest=dig).status_code == 401


@pytest.mark.parametrize("opts,why", [
    ({"audience": "https://other-sp.example"}, "wrong audience"),
    ({"recipient": "https://evil.example/acs"}, "wrong recipient"),
    ({"issuer": "https://evil-idp.example/metadata"}, "wrong issuer"),
    ({"not_after": -3600, "not_before": -7200}, "assertion expired"),
    ({"not_before": 3600, "not_after": 7200}, "assertion not yet valid"),
    ({"conf_after": -3600}, "confirmation expired"),
    ({"conf_before": 3600}, "confirmation not yet valid"),
    ({"session_after": -3600}, "idp session over"),
    ({"status": "urn:oasis:names:tc:SAML:2.0:status:Requester"}, "failure status"),
    ({"version": "1.1"}, "bad version"),
    ({"drop": ("conditions",)}, "no conditions"),
    ({"drop": ("subject",)}, "no subject"),
    ({"nameid_comment": True}, "comment injected in NameID"),
])
def test_invalid_assertions_are_refused(client, flow, opts, why):
    assert flow.login(**opts).status_code == 401, why


def test_a_restriction_listing_our_audience_among_others_is_accepted(client, flow):
    assert flow.login(two_audiences=True).status_code == 303


def test_wrong_destination_on_a_signed_response_is_refused(client, flow):
    assert flow.login(sign="response", destination="https://evil.example/acs").status_code == 401


def test_unsolicited_and_unknown_request_ids_are_refused(client, flow):
    assert flow.login(request_id="_never_issued").status_code == 401
    flow.start()
    unsolicited = su.response_b64(*flow.idp, request_id="")
    assert flow.post(unsolicited).status_code == 401, "IdP-initiated (no InResponseTo) is not supported"


def test_the_same_response_cannot_be_replayed(client, flow, idp_rsa):
    rid = flow.start()
    b64 = su.response_b64(*idp_rsa, request_id=rid)
    assert flow.post(b64).status_code == 303
    assert flow.post(b64).status_code == 401


def test_an_assertion_id_is_single_use_even_across_new_requests(client, flow, idp_rsa):
    assert flow.post(su.response_b64(*idp_rsa, request_id=flow.start(), assertion_id="_same")).status_code == 303
    assert flow.post(su.response_b64(*idp_rsa, request_id=flow.start(), assertion_id="_same")).status_code == 401


def test_a_response_cannot_be_used_for_a_request_of_another_tenant(client, flow, idp_rsa, globex):
    rid = flow.start()
    assert flow.post(su.response_b64(*idp_rsa, request_id=rid), tenant="globex").status_code == 404


def test_expired_pending_requests_are_not_accepted(client, flow, idp_rsa):
    rid = flow.start()
    with db.get_engine().begin() as c:
        c.execute(models.saml_requests.update().values(expires_at=datetime.now(timezone.utc) - timedelta(minutes=1)))
    assert flow.post(su.response_b64(*idp_rsa, request_id=rid)).status_code == 401


def test_doctype_and_entities_are_rejected_before_parsing(client, flow, idp_rsa):
    rid = flow.start()
    xml = etree.tostring(su.response_tree(*idp_rsa, request_id=rid))
    for dtd in (b'<!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>', b'<!DOCTYPE lolz [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]>'):
        evil = dtd + xml
        assert flow.post(base64.b64encode(evil).decode()).status_code == 401


def test_encrypted_assertions_are_refused(client, flow, idp_rsa):
    rid = flow.start()
    t = su.response_tree(*idp_rsa, request_id=rid)
    t.append(etree.Element("{%s}EncryptedAssertion" % NS_A))
    assert flow.post(su.encode(t)).status_code == 401


@pytest.mark.parametrize("payload", ["", "!!!not base64!!!", base64.b64encode(b"<not xml").decode(), base64.b64encode(b"<a/>").decode(),
                                     pytest.param(base64.b64encode(b"x" * 300_000).decode(), id="oversized")])
def test_garbage_never_causes_a_5xx(client, flow, payload):
    flow.start()
    assert flow.post(payload).status_code in (400, 401, 413)


def test_acs_rejects_wrong_content_type_and_missing_field(client, flow):
    assert client.post("/v1/auth/saml/acme/acs", json={"SAMLResponse": "x"}).status_code == 415
    assert client.post("/v1/auth/saml/acme/acs", content="a=b", headers={"Content-Type": "application/x-www-form-urlencoded"}).status_code == 400
    assert client.post("/v1/auth/saml/acme/acs", content="SAMLResponse=a&SAMLResponse=b", headers={"Content-Type": "application/x-www-form-urlencoded"}).status_code == 400


def test_unmapped_group_gets_nothing_unless_a_default_role_is_configured(client, flow, acme, idp_rsa):
    assert flow.login(groups=("everyone",)).status_code == 403
    client.put("/v1/tenants/acme/integrations/saml", headers=acme.admin, json=cfg_body(idp_rsa[1], default_role="viewer"))
    tok = token_of(flow.login(groups=("everyone",)))
    assert client.get("/v1/tenants/acme/me", headers=bearer(tok)).json()["role"] == "viewer"


def test_ci_cannot_be_granted_through_sso(client, acme, idp_rsa):
    r = client.put("/v1/tenants/acme/integrations/saml", headers=acme.admin, json=cfg_body(idp_rsa[1], role_map={"g": "ci"}))
    assert r.status_code == 422


# ---- sessions -------------------------------------------------------------------------------------------------------------------

def test_logout_revokes_the_session_immediately(client, flow):
    tok = token_of(flow.login())
    assert client.get("/v1/tenants/acme/me", headers=bearer(tok)).status_code == 200
    assert client.post("/v1/auth/logout", headers=bearer(tok)).status_code == 200
    assert client.get("/v1/tenants/acme/me", headers=bearer(tok)).status_code in (401, 403)


def test_removing_the_saml_configuration_revokes_every_session(client, flow, sso):
    tok = token_of(flow.login())
    r = client.delete("/v1/tenants/acme/integrations/saml", headers=sso.admin)
    assert r.json()["sessions_revoked"] == 1
    assert client.get("/v1/tenants/acme/me", headers=bearer(tok)).status_code in (401, 403)
    assert client.get("/v1/auth/saml/acme/login", follow_redirects=False).status_code == 404


def test_session_lifetime_is_capped_by_the_idp_session(client, flow):
    tok = token_of(flow.login(session_after=120))
    with db.get_engine().connect() as c:
        row = c.execute(models.sso_sessions.select()).first()
    exp = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=timezone.utc)
    assert exp - datetime.now(timezone.utc) < timedelta(minutes=4), "min(8h, IdP SessionNotOnOrAfter)"
    assert tok


def test_expired_sessions_stop_working(client, flow):
    tok = token_of(flow.login())
    with db.get_engine().begin() as c:
        c.execute(models.sso_sessions.update().values(expires_at=datetime.now(timezone.utc) - timedelta(seconds=1)))
    assert client.get("/v1/tenants/acme/me", headers=bearer(tok)).status_code in (401, 403)


def test_a_suspended_tenant_loses_saml_access(client, flow, acme):
    tok = token_of(flow.login())
    client.patch("/v1/admin/tenants/acme", headers={"X-API-Key": "platform-key"}, json={"status": "suspended"})
    assert client.get("/v1/tenants/acme/me", headers=bearer(tok)).status_code in (401, 403)


def test_login_is_audited_without_assertion_contents(client, flow, acme):
    flow.login()
    audit = client.get("/v1/tenants/acme/audit", headers=acme.admin).json()
    hit = [a for a in audit if a["action"] == "sso.saml.login"]
    assert hit and hit[0]["actor"] == "saml:ana@corp.example"


# ---- configuration validation ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("over,why", [
    ({"sso_url": "http://idp.example.com/sso"}, "plain http sso_url"),
    ({"acs_url": "http://x/acs"}, "plain http acs"),
    ({"return_url": "javascript:alert(1)"}, "script return_url"),
    ({"return_url": "https://user:pw@dash.example/"}, "credentials in url"),
    ({"idp_certs": ["not a pem"]}, "bad pem"),
    ({"idp_certs": []}, "no certs"),
    ({"role_map": {}}, "empty role map"),
    ({"role_map": {"g": "root"}}, "unknown role"),
    ({"unexpected": 1}, "extra field"),
])
def test_config_validation(client, acme, idp_rsa, over, why):
    r = client.put("/v1/tenants/acme/integrations/saml", headers=acme.admin, json=cfg_body(idp_rsa[1], **over))
    assert r.status_code == 422, why


def test_weak_rsa_keys_are_refused(client, acme):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "weak")])
    now = datetime.now(timezone.utc)
    cert = x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key()).serial_number(1) \
        .not_valid_before(now).not_valid_after(now + timedelta(days=1)).sign(key, hashes.SHA256())
    pem = cert.public_bytes(serialization.Encoding.PEM).decode()
    assert client.put("/v1/tenants/acme/integrations/saml", headers=acme.admin, json=cfg_body(pem)).status_code == 422


def test_verify_response_is_pure_and_reports_stable_reason_tags(idp_rsa):
    cfg = saml.validate_config(cfg_body(idp_rsa[1]))
    with pytest.raises(saml.SAMLError) as e:
        saml.verify_response(cfg, su.response_b64(*idp_rsa, sign="none"), datetime.now(timezone.utc))
    assert e.value.reason == "unsigned"
    a = saml.verify_response(cfg, su.response_b64(*idp_rsa, request_id="_abc"), datetime.now(timezone.utc))
    assert a.in_response_to == "_abc" and a.email == "ana@corp.example" and a.groups == ["sg-analysts"]
