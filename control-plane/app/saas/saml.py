"""SAML 2.0 Web Browser SSO (Service Provider, SP-initiated) — strict, small, deny-by-default.

Scope: HTTP-Redirect AuthnRequest, HTTP-POST Response, bearer subject confirmation. Not supported (and refused, never
half-handled): IdP-initiated login, encrypted assertions, artifact binding, single logout, signed AuthnRequests.

XML-signature attacks are the whole risk of a SAML SP, so each defence is explicit and has a test (test_saas_saml.py):
  * the IdP's certificate(s) are PINNED in the tenant configuration; whatever key material the message carries is ignored;
  * only the element returned by the signature verifier (`signed_xml`) is ever read — never the original tree — which kills
    signature-wrapping (XSW) by construction; exactly one assertion is accepted and it must be that signed element or inside it;
  * SHA-1 and HMAC signature methods are refused; only RSA/ECDSA with SHA-256/384/512;
  * DOCTYPE / entity declarations are rejected before parsing (XXE, billion laughs), the parser resolves nothing, input is size-capped;
  * the NameID must be a single text node: `user@ok.example<!---->.evil` style comment injection is refused;
  * `InResponseTo` must match an AuthnRequest this service issued (one-shot, 10 minutes) and the assertion id may be used once;
  * Issuer, Audience, Recipient, NotBefore/NotOnOrAfter (with 60 s skew) are all mandatory and exact.
"""
import base64
import re
import secrets
import zlib
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlparse

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from lxml import etree  # type: ignore[import-untyped]
from signxml import DigestAlgorithm, SignatureConfiguration, SignatureMethod, XMLVerifier
from signxml.exceptions import SignXMLException

from .security import ROLE_RANK

NS = {"samlp": "urn:oasis:names:tc:SAML:2.0:protocol", "saml": "urn:oasis:names:tc:SAML:2.0:assertion", "ds": "http://www.w3.org/2000/09/xmldsig#"}
MAX_RESPONSE_BYTES = 256 * 1024
SKEW = timedelta(seconds=60)
MAX_ATTRS = 200
MAX_VALUE = 500

ALLOWED_SIGNATURES = frozenset({SignatureMethod.RSA_SHA256, SignatureMethod.RSA_SHA384, SignatureMethod.RSA_SHA512,
                                SignatureMethod.ECDSA_SHA256, SignatureMethod.ECDSA_SHA384, SignatureMethod.ECDSA_SHA512})
ALLOWED_DIGESTS = frozenset({DigestAlgorithm.SHA256, DigestAlgorithm.SHA384, DigestAlgorithm.SHA512})
EMAIL_ATTRS = ("email", "mail", "emailaddress", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
               "urn:oid:0.9.2342.19200300.100.1.3")
_FORBIDDEN = re.compile(rb"<!\s*(DOCTYPE|ENTITY)", re.I)


class SAMLError(ValueError):
    """Rejected. `reason` is a stable machine tag for logs/tests; clients only ever see a generic 401/403."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class SAMLConfigError(ValueError):
    pass


@dataclass(frozen=True)
class Assertion:
    assertion_id: str
    in_response_to: str
    name_id: str
    email: str | None
    groups: list[str]
    not_on_or_after: datetime
    session_not_on_or_after: datetime | None
    attributes: dict[str, list[str]] = field(default_factory=dict)


# ---- configuration ----------------------------------------------------------------------------------------------------------

def _url_ok(u: str, allow_loopback_http: bool) -> bool:
    p = urlparse(u)
    loop = allow_loopback_http and p.scheme == "http" and p.hostname in ("localhost", "127.0.0.1")
    return bool(p.hostname) and (p.scheme == "https" or loop) and not p.username and not p.password


def _canonical_cert(pem: str) -> str:
    try:
        cert = x509.load_pem_x509_certificate(pem.encode())
    except ValueError:
        raise SAMLConfigError("idp_certs must be PEM X.509 certificates") from None
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        if pub.key_size < 2048:
            raise SAMLConfigError("RSA keys below 2048 bits are refused")
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        if pub.curve.key_size < 256:
            raise SAMLConfigError("EC keys below 256 bits are refused")
    else:
        raise SAMLConfigError("only RSA and EC certificates are supported")
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def validate_config(cfg: dict, allow_loopback_http: bool = False) -> dict:
    allowed = {"idp_entity_id", "sso_url", "idp_certs", "sp_entity_id", "acs_url", "role_attribute", "role_map", "default_role", "enabled", "return_url",
               "slo_url", "idp_slo_url"}
    extra = set(cfg) - allowed
    if extra:
        raise SAMLConfigError(f"unexpected fields: {sorted(extra)}")
    idp, sp = str(cfg.get("idp_entity_id", "")), str(cfg.get("sp_entity_id", ""))
    if not idp or len(idp) > 300 or not sp or len(sp) > 300:
        raise SAMLConfigError("idp_entity_id and sp_entity_id are required")
    for name in ("sso_url", "acs_url", "return_url"):
        if not _url_ok(str(cfg.get(name, "")), allow_loopback_http):
            raise SAMLConfigError(f"{name} must be an https URL without credentials")
    certs = cfg.get("idp_certs")
    if not isinstance(certs, list) or not 1 <= len(certs) <= 3 or not all(isinstance(c, str) for c in certs):
        raise SAMLConfigError("idp_certs must list 1 to 3 PEM certificates (several allow IdP key rotation)")
    role_map = cfg.get("role_map") or {}
    if not isinstance(role_map, dict) or not role_map or len(role_map) > 100:
        raise SAMLConfigError("role_map must map at least one IdP group to a role")
    for g, r in role_map.items():
        if not isinstance(g, str) or not g or r not in ROLE_RANK:
            raise SAMLConfigError("role_map values must be viewer, analyst or admin (ci cannot be granted through SSO)")
    default = cfg.get("default_role")
    if default is not None and default not in ROLE_RANK:
        raise SAMLConfigError("default_role must be viewer, analyst, admin or null")
    attr = str(cfg.get("role_attribute", "groups"))
    if not attr or len(attr) > 300:
        raise SAMLConfigError("role_attribute is malformed")
    for name in ("slo_url", "idp_slo_url"):
        if cfg.get(name) is not None and not _url_ok(str(cfg[name]), allow_loopback_http):
            raise SAMLConfigError(f"{name} must be an https URL without credentials")
    return {"slo_url": cfg.get("slo_url"), "idp_slo_url": cfg.get("idp_slo_url"),
            "idp_entity_id": idp, "sso_url": cfg["sso_url"], "idp_certs": [_canonical_cert(c) for c in certs], "sp_entity_id": sp,
            "acs_url": cfg["acs_url"], "role_attribute": attr, "role_map": role_map, "default_role": default,
            "enabled": bool(cfg.get("enabled", True)), "return_url": cfg["return_url"]}


def public_summary(cfg: dict | None) -> dict | None:
    if not cfg or not cfg.get("enabled"):
        return None
    return {"entity_id": cfg["sp_entity_id"], "acs_url": cfg["acs_url"]}


# ---- SP side messages --------------------------------------------------------------------------------------------------------

def new_request_id() -> str:
    return "_" + secrets.token_hex(16)


def build_authn_request(cfg: dict, request_id: str, now: datetime) -> str:
    """The redirect-binding URL that starts the login at the IdP."""
    issue = now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    esc = lambda s: s.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")  # noqa: E731
    xml = (f'<samlp:AuthnRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="{request_id}" Version="2.0" '
           f'IssueInstant="{issue}" Destination="{esc(cfg["sso_url"])}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" '
           f'AssertionConsumerServiceURL="{esc(cfg["acs_url"])}"><saml:Issuer>{esc(cfg["sp_entity_id"])}</saml:Issuer>'
           f'<samlp:NameIDPolicy AllowCreate="true"/></samlp:AuthnRequest>')
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = c.compress(xml.encode()) + c.flush()
    sep = "&" if "?" in cfg["sso_url"] else "?"
    return f'{cfg["sso_url"]}{sep}SAMLRequest={quote(base64.b64encode(deflated).decode(), safe="")}&RelayState={quote(request_id, safe="")}'


def metadata_xml(cfg: dict) -> str:
    esc = lambda s: s.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")  # noqa: E731
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            f'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="{esc(cfg["sp_entity_id"])}">'
            '<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
            '<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>'
            f'<md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{esc(cfg["acs_url"])}" index="0" isDefault="true"/>'
            '</md:SPSSODescriptor></md:EntityDescriptor>')


# ---- verification -----------------------------------------------------------------------------------------------------------

def _parse(raw: bytes) -> etree._Element:
    if len(raw) > MAX_RESPONSE_BYTES:
        raise SAMLError("too_large")
    if _FORBIDDEN.search(raw):
        raise SAMLError("doctype_or_entity")
    parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False, huge_tree=False, remove_pis=True)
    try:
        root = etree.fromstring(raw, parser)
    except etree.XMLSyntaxError:
        raise SAMLError("malformed_xml") from None
    if root.getroottree().docinfo.doctype or root.getroottree().docinfo.internalDTD is not None:
        raise SAMLError("doctype_or_entity")
    # Comments are canonicalised away before signing, so a comment inside a text node splits it differently for the signature
    # check and for whoever reads the tree afterwards (the classic `user@ok<!---->.evil` attack). No legitimate IdP needs them.
    if any(True for _ in root.iter(etree.Comment)):
        raise SAMLError("comments_not_allowed")
    return root


def _q(prefix: str, tag: str) -> str:
    return f"{{{NS[prefix]}}}{tag}"


def _time(value: str | None, reason: str) -> datetime:
    if not value:
        raise SAMLError(reason)
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,9})?Z", value.strip())
    if not m:
        raise SAMLError(reason)      # only UTC 'Z' timestamps: an offset-less one would be silently local time
    frac = (m.group(2) or "")[:7]
    return datetime.strptime(m.group(1) + frac, "%Y-%m-%dT%H:%M:%S" + (".%f" if frac else "")).replace(tzinfo=timezone.utc)


def _text(el: etree._Element | None, reason: str) -> str:
    if el is None or len(el) != 0 or el.text is None or not el.text.strip():
        raise SAMLError(reason)      # a comment or child element inside the text node is a classic injection vector
    return el.text.strip()


def _verify_signature(root: etree._Element, certs: list[str]) -> etree._Element:
    """Return the verified element (Assertion or Response). Never read anything outside the returned element."""
    sigs = root.findall(".//" + _q("ds", "Signature"))
    if not sigs:
        raise SAMLError("unsigned")
    assertions = root.findall(_q("saml", "Assertion"))
    if len(assertions) != 1 or root.find(_q("saml", "EncryptedAssertion")) is not None:
        raise SAMLError("assertion_count")
    assertion = assertions[0]
    allowed_parents = {root, assertion}
    if len(sigs) > 2 or any(s.getparent() not in allowed_parents for s in sigs):
        raise SAMLError("unexpected_signature_position")
    if sum(1 for s in sigs if s.getparent() is assertion) > 1 or sum(1 for s in sigs if s.getparent() is root) > 1:
        raise SAMLError("unexpected_signature_position")
    on_assertion = any(s.getparent() is assertion for s in sigs)
    location = "./" + _q("saml", "Assertion") + "/" if on_assertion else "./"
    config = SignatureConfiguration(require_x509=True, location=location, expect_references=1,
                                    signature_methods=ALLOWED_SIGNATURES, digest_algorithms=ALLOWED_DIGESTS)
    last: Exception | None = None
    for pem in certs:
        try:
            res = XMLVerifier().verify(root, x509_cert=pem, expect_config=config, id_attribute="ID")
        except (SignXMLException, ValueError, etree.LxmlError) as e:
            last = e
            continue
        if isinstance(res, list) or res.signed_xml is None:
            raise SAMLError("unexpected_references")
        signed = res.signed_xml
        if signed.tag not in (_q("saml", "Assertion"), _q("samlp", "Response")):
            raise SAMLError("signed_element_not_assertion_or_response")
        if on_assertion and signed.tag != _q("saml", "Assertion"):
            raise SAMLError("signed_element_mismatch")
        return signed
    raise SAMLError("bad_signature" + (":" + type(last).__name__ if last else ""))


def verify_response(cfg: dict, response_b64: str, now: datetime) -> Assertion:
    """Validate a base64 SAMLResponse. Raises SAMLError; on success returns facts taken ONLY from the signed assertion."""
    try:
        raw = base64.b64decode(response_b64, validate=True)
    except (ValueError, TypeError):
        raise SAMLError("bad_base64") from None
    root = _parse(raw)
    if root.tag != _q("samlp", "Response"):
        raise SAMLError("not_a_response")
    status = root.find(f"{_q('samlp', 'Status')}/{_q('samlp', 'StatusCode')}")
    if status is None or status.get("Value") != "urn:oasis:names:tc:SAML:2.0:status:Success":
        raise SAMLError("status_not_success")
    signed = _verify_signature(root, cfg["idp_certs"])
    # --- from here on, `signed` is the only source of data ---
    if signed.tag == _q("samlp", "Response"):
        found = signed.findall(_q("saml", "Assertion"))
        if len(found) != 1:
            raise SAMLError("assertion_count")
        a = found[0]
        resp_dest = signed.get("Destination")
        if resp_dest is not None and resp_dest != cfg["acs_url"]:
            raise SAMLError("destination_mismatch")
    else:
        a = signed
    if a.get("Version") != "2.0":
        raise SAMLError("bad_version")
    aid = a.get("ID")
    if not aid or len(aid) > 128:
        raise SAMLError("missing_id")
    if _text(a.find(_q("saml", "Issuer")), "missing_issuer") != cfg["idp_entity_id"]:
        raise SAMLError("issuer_mismatch")

    subject = a.find(_q("saml", "Subject"))
    if subject is None:
        raise SAMLError("missing_subject")
    name_id = _text(subject.find(_q("saml", "NameID")), "bad_nameid")
    if len(name_id) > 256:
        raise SAMLError("bad_nameid")
    confirmations = [c for c in subject.findall(_q("saml", "SubjectConfirmation")) if c.get("Method") == "urn:oasis:names:tc:SAML:2.0:cm:bearer"]
    if len(confirmations) != 1:
        raise SAMLError("no_bearer_confirmation")
    data = confirmations[0].find(_q("saml", "SubjectConfirmationData"))
    if data is None:
        raise SAMLError("no_confirmation_data")
    if data.get("Recipient") != cfg["acs_url"]:
        raise SAMLError("recipient_mismatch")
    conf_end = _time(data.get("NotOnOrAfter"), "bad_confirmation_time")
    if conf_end + SKEW <= now:
        raise SAMLError("confirmation_expired")
    if data.get("NotBefore") and _time(data.get("NotBefore"), "bad_confirmation_time") - SKEW > now:
        raise SAMLError("confirmation_not_yet_valid")
    irt = data.get("InResponseTo")
    if not irt or len(irt) > 64:
        raise SAMLError("unsolicited_response")       # IdP-initiated login is deliberately not supported

    cond = a.find(_q("saml", "Conditions"))
    if cond is None:
        raise SAMLError("missing_conditions")
    end = _time(cond.get("NotOnOrAfter"), "bad_conditions_time")
    if end + SKEW <= now:
        raise SAMLError("assertion_expired")
    if cond.get("NotBefore") and _time(cond.get("NotBefore"), "bad_conditions_time") - SKEW > now:
        raise SAMLError("assertion_not_yet_valid")
    restrictions = cond.findall(_q("saml", "AudienceRestriction"))
    if not restrictions:
        raise SAMLError("missing_audience")
    for r in restrictions:
        if cfg["sp_entity_id"] not in [(x.text or "").strip() for x in r.findall(_q("saml", "Audience"))]:
            raise SAMLError("audience_mismatch")

    session_end = None
    for st in a.findall(_q("saml", "AuthnStatement")):
        if st.get("SessionNotOnOrAfter"):
            t = _time(st.get("SessionNotOnOrAfter"), "bad_session_time")
            session_end = t if session_end is None else min(session_end, t)
    if session_end is not None and session_end + SKEW <= now:
        raise SAMLError("session_expired")

    attrs: dict[str, list[str]] = {}
    for stmt in a.findall(_q("saml", "AttributeStatement")):
        for at in stmt.findall(_q("saml", "Attribute")):
            if len(attrs) >= MAX_ATTRS:
                raise SAMLError("too_many_attributes")
            name = at.get("Name") or ""
            vals = []
            for v in at.findall(_q("saml", "AttributeValue")):
                if len(v) == 0 and v.text and len(v.text) <= MAX_VALUE:
                    vals.append(v.text.strip())
            attrs.setdefault(name, []).extend(vals)
    email = next((attrs[k][0].lower() for k in attrs if k.lower() in EMAIL_ATTRS and attrs[k]), None)
    if email is None and "@" in name_id:
        email = name_id.lower()
    if email is not None and not re.fullmatch(r"[^@\s]{1,128}@[^@\s]{1,200}", email):
        email = None
    return Assertion(aid, irt, name_id, email, attrs.get(cfg["role_attribute"], []), end, session_end, attrs)


# ---- single logout ---------------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class LogoutRequest:
    request_id: str
    name_id: str
    not_on_or_after: datetime


def _esc(s: str) -> str:
    return s.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")


def _redirect(url: str, param: str, xml: str, relay: str | None) -> str:
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    deflated = c.compress(xml.encode()) + c.flush()
    sep = "&" if "?" in url else "?"
    out = f'{url}{sep}{param}={quote(base64.b64encode(deflated).decode(), safe="")}'
    return out + (f"&RelayState={quote(relay, safe='')}" if relay else "")


def build_logout_response(cfg: dict, in_response_to: str, now: datetime, relay: str | None) -> str:
    """Redirect-binding answer to an IdP LogoutRequest (unsigned, as declared in our metadata)."""
    xml = (f'<samlp:LogoutResponse xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="{new_request_id()}" Version="2.0" '
           f'IssueInstant="{now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}" Destination="{_esc(cfg["idp_slo_url"])}" '
           f'InResponseTo="{_esc(in_response_to)}"><saml:Issuer>{_esc(cfg["sp_entity_id"])}</saml:Issuer><samlp:Status>'
           f'<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>')
    return _redirect(cfg["idp_slo_url"], "SAMLResponse", xml, relay)


def build_logout_request(cfg: dict, name_id: str, now: datetime) -> str:
    """SP-initiated logout: ask the IdP to end its own session as well."""
    xml = (f'<samlp:LogoutRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="{new_request_id()}" Version="2.0" '
           f'IssueInstant="{now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")}" Destination="{_esc(cfg["idp_slo_url"])}">'
           f'<saml:Issuer>{_esc(cfg["sp_entity_id"])}</saml:Issuer><saml:NameID>{_esc(name_id)}</saml:NameID></samlp:LogoutRequest>')
    return _redirect(cfg["idp_slo_url"], "SAMLRequest", xml, None)


def verify_logout_request(cfg: dict, request_b64: str, now: datetime) -> LogoutRequest:
    """Validate an IdP-initiated LogoutRequest (POST binding). It must be signed by a pinned certificate: honouring unsigned
    requests would let anyone end other people sessions."""
    try:
        raw = base64.b64decode(request_b64, validate=True)
    except (ValueError, TypeError):
        raise SAMLError("bad_base64") from None
    root = _parse(raw)
    if root.tag != _q("samlp", "LogoutRequest"):
        raise SAMLError("not_a_logout_request")
    sigs = root.findall(".//" + _q("ds", "Signature"))
    if len(sigs) != 1 or sigs[0].getparent() is not root:
        raise SAMLError("unsigned" if not sigs else "unexpected_signature_position")
    config = SignatureConfiguration(require_x509=True, location="./", expect_references=1,
                                    signature_methods=ALLOWED_SIGNATURES, digest_algorithms=ALLOWED_DIGESTS)
    signed = None
    for pem in cfg["idp_certs"]:
        try:
            res = XMLVerifier().verify(root, x509_cert=pem, expect_config=config, id_attribute="ID")
        except (SignXMLException, ValueError, etree.LxmlError):
            continue
        if isinstance(res, list) or res.signed_xml is None or res.signed_xml.tag != _q("samlp", "LogoutRequest"):
            raise SAMLError("unexpected_references")
        signed = res.signed_xml
        break
    if signed is None:
        raise SAMLError("bad_signature")
    rid = signed.get("ID")
    if signed.get("Version") != "2.0" or not rid or len(rid) > 128:
        raise SAMLError("missing_id")
    if _text(signed.find(_q("saml", "Issuer")), "missing_issuer") != cfg["idp_entity_id"]:
        raise SAMLError("issuer_mismatch")
    if cfg.get("slo_url") and signed.get("Destination") != cfg["slo_url"]:
        raise SAMLError("destination_mismatch")
    issued = _time(signed.get("IssueInstant"), "bad_issue_instant")
    if abs(now - issued) > timedelta(minutes=10):
        raise SAMLError("stale_request")
    end = _time(signed.get("NotOnOrAfter"), "bad_time") if signed.get("NotOnOrAfter") else issued + timedelta(minutes=10)
    if end + SKEW <= now:
        raise SAMLError("expired")
    name_id = _text(signed.find(_q("saml", "NameID")), "bad_nameid")
    if len(name_id) > 256:
        raise SAMLError("bad_nameid")
    return LogoutRequest(rid, name_id, end)


def map_role(cfg: dict, groups: list[str]) -> str | None:
    roles = [cfg["role_map"][g] for g in groups if g in cfg["role_map"]]
    if roles:
        return max(roles, key=lambda r: ROLE_RANK[r])
    return cfg.get("default_role")
