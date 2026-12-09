"""A SAML identity-provider simulator for tests: builds and signs Responses, and every kind of broken one."""
import base64
import copy
import uuid
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from lxml import etree
from signxml import XMLSigner, methods

NS_P = "urn:oasis:names:tc:SAML:2.0:protocol"
NS_A = "urn:oasis:names:tc:SAML:2.0:assertion"
NS_D = "http://www.w3.org/2000/09/xmldsig#"
IDP = "https://idp.example.com/metadata"
SP = "https://api.shadow.example/sp"
ACS = "https://api.shadow.example/v1/auth/saml/acme/acs"
SSO_URL = "https://idp.example.com/sso"
RETURN_URL = "https://dashboard.example/"
EXC = "http://www.w3.org/2001/10/xml-exc-c14n#"


def _fmt(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_identity(kind: str = "rsa", cn: str = "idp.example.com"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048) if kind == "rsa" else ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=365)).sign(key, hashes.SHA256()))
    return (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode(),
            cert.public_bytes(serialization.Encoding.PEM).decode())


class Opts(dict):
    """Keyword options with defaults; unknown keys are a typo in the test and fail loudly."""
    DEFAULTS = dict(request_id="_req", name_id="ana@corp.example", groups=("sg-analysts",), email="ana@corp.example", issuer=IDP, audience=SP,
                    recipient=ACS, destination=ACS, not_before=-30, not_after=300, conf_after=300, conf_before=None, assertion_id=None,
                    sign="assertion", sig_alg="rsa-sha256", digest="sha256", status="urn:oasis:names:tc:SAML:2.0:status:Success",
                    session_after=None, nameid_comment=False, extra_in_assertion="", two_audiences=False, version="2.0", drop=(), key=None, cert=None)

    def __init__(self, **kw):
        bad = set(kw) - set(self.DEFAULTS)
        assert not bad, f"unknown option(s) {bad}"
        super().__init__({**self.DEFAULTS, **kw})


def assertion_xml(o: Opts, now: datetime) -> str:
    aid = o["assertion_id"] or "_a" + uuid.uuid4().hex
    nid = f"ana{'<!--x-->'}@corp.example" if o["nameid_comment"] else o["name_id"]
    groups = "".join(f"<saml:AttributeValue>{g}</saml:AttributeValue>" for g in o["groups"])
    conf_before = f' NotBefore="{_fmt(now + timedelta(seconds=o["conf_before"]))}"' if o["conf_before"] is not None else ""
    irt = f' InResponseTo="{o["request_id"]}"' if o["request_id"] else ""
    sess = f' SessionNotOnOrAfter="{_fmt(now + timedelta(seconds=o["session_after"]))}"' if o["session_after"] is not None else ""
    aud = f"<saml:Audience>{o['audience']}</saml:Audience>" + ("<saml:Audience>other</saml:Audience>" if o["two_audiences"] else "")
    parts = {
        "issuer": f"<saml:Issuer>{o['issuer']}</saml:Issuer>",
        "sig": f'<ds:Signature Id="placeholder" xmlns:ds="{NS_D}"/>' if o["sign"] in ("assertion", "both") else "",
        "subject": (f'<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{nid}</saml:NameID>'
                    f'<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData{irt} '
                    f'Recipient="{o["recipient"]}" NotOnOrAfter="{_fmt(now + timedelta(seconds=o["conf_after"]))}"{conf_before}/>'
                    f'</saml:SubjectConfirmation></saml:Subject>'),
        "conditions": (f'<saml:Conditions NotBefore="{_fmt(now + timedelta(seconds=o["not_before"]))}" NotOnOrAfter="{_fmt(now + timedelta(seconds=o["not_after"]))}">'
                       f'<saml:AudienceRestriction>{aud}</saml:AudienceRestriction></saml:Conditions>'),
        "authn": f'<saml:AuthnStatement AuthnInstant="{_fmt(now)}"{sess}><saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>',
        "attrs": ('<saml:AttributeStatement>'
                  f'<saml:Attribute Name="email"><saml:AttributeValue>{o["email"]}</saml:AttributeValue></saml:Attribute>'
                  f'<saml:Attribute Name="groups">{groups}</saml:Attribute></saml:AttributeStatement>'),
    }
    body = "".join(v for k, v in parts.items() if k not in o["drop"])
    return (f'<saml:Assertion xmlns:saml="{NS_A}" xmlns:ds="{NS_D}" ID="{aid}" Version="{o["version"]}" IssueInstant="{_fmt(now)}">'
            f'{body}{o["extra_in_assertion"]}</saml:Assertion>')


def _sign(el: etree._Element, o: Opts, key: str, cert: str) -> etree._Element:
    s = XMLSigner(method=methods.enveloped, signature_algorithm=o["sig_alg"], digest_algorithm=o["digest"], c14n_algorithm=EXC)
    return s.sign(el, key=key, cert=cert, reference_uri="#" + el.get("ID"), id_attribute="ID")


def response_tree(idp_key: str, idp_cert: str, now: datetime | None = None, **kw) -> etree._Element:
    o = Opts(**kw)
    now = now or datetime.now(timezone.utc)
    key, cert = o["key"] or idp_key, o["cert"] or idp_cert
    a = etree.fromstring(assertion_xml(o, now))
    if o["sign"] in ("assertion", "both"):
        a = _sign(a, o, key, cert)
    rid = "_r" + uuid.uuid4().hex
    resp = etree.fromstring(
        f'<samlp:Response xmlns:samlp="{NS_P}" xmlns:saml="{NS_A}" xmlns:ds="{NS_D}" ID="{rid}" Version="2.0" IssueInstant="{_fmt(now)}" '
        f'Destination="{o["destination"]}"><saml:Issuer>{o["issuer"]}</saml:Issuer><samlp:Status><samlp:StatusCode Value="{o["status"]}"/></samlp:Status>'
        + ('<ds:Signature Id="placeholder"/>' if o["sign"] in ("response", "both") else "") + '</samlp:Response>')
    resp.append(a)
    if o["sign"] in ("response", "both"):
        resp = _sign(resp, o, key, cert)
    return resp


def encode(tree: etree._Element) -> str:
    return base64.b64encode(etree.tostring(tree)).decode()


def response_b64(idp_key: str, idp_cert: str, **kw) -> str:
    return encode(response_tree(idp_key, idp_cert, **kw))


def clone(tree: etree._Element) -> etree._Element:
    return copy.deepcopy(tree)


def logout_request_b64(idp_key: str, idp_cert: str, name_id: str = "ana@corp.example", destination: str = "https://api.shadow.example/v1/auth/saml/acme/slo",
                       issuer: str = IDP, issued_offset: int = 0, sign: bool = True, key: str | None = None, cert: str | None = None,
                       rid: str | None = None) -> str:
    now = datetime.now(timezone.utc) + timedelta(seconds=issued_offset)
    rid = rid or "_l" + uuid.uuid4().hex
    xml = (f'<samlp:LogoutRequest xmlns:samlp="{NS_P}" xmlns:saml="{NS_A}" xmlns:ds="{NS_D}" ID="{rid}" Version="2.0" IssueInstant="{_fmt(now)}" '
           f'Destination="{destination}"><saml:Issuer>{issuer}</saml:Issuer>'
           + ('<ds:Signature Id="placeholder"/>' if sign else "")
           + f'<saml:NameID>{name_id}</saml:NameID></samlp:LogoutRequest>')
    tree = etree.fromstring(xml)
    if sign:
        s = XMLSigner(method=methods.enveloped, signature_algorithm="rsa-sha256", digest_algorithm="sha256", c14n_algorithm=EXC)
        tree = s.sign(tree, key=key or idp_key, cert=cert or idp_cert, reference_uri="#" + rid, id_attribute="ID")
    return encode(tree)
