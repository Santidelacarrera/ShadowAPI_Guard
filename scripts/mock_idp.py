"""A tiny OpenID Connect provider for LOCAL DEVELOPMENT AND TESTS ONLY (authorisation code + PKCE, RS256, JWKS).

    python scripts/mock_idp.py --port 18200 --email ana@corp.example --groups sg-admins

It auto-approves every authorisation request as the configured user, verifies PKCE and the redirect URI at the token
endpoint, and signs ID tokens with a throw-away RSA key. NEVER expose it: it has no authentication by design.
Used to exercise the dashboard's SSO flow against a real browser without any external IdP.
"""
import argparse
import base64
import hashlib
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KID = "mock-" + secrets.token_hex(4)
CODES: dict[str, dict] = {}
LOCK = threading.Lock()
CFG = {"issuer": "", "email": "ana@corp.example", "groups": ["sg-admins"], "client_id": "dashboard-client"}


def b64url(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "content-type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

    def _json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._cors()
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):  # noqa: N802
        self.send_response(204)
        self._cors()
        self.end_headers()

    def do_GET(self):  # noqa: N802
        u = urlparse(self.path)
        iss = CFG["issuer"]
        if u.path == "/.well-known/openid-configuration":
            return self._json({"issuer": iss, "authorization_endpoint": iss + "/authorize", "token_endpoint": iss + "/token",
                               "jwks_uri": iss + "/jwks.json", "id_token_signing_alg_values_supported": ["RS256"],
                               "code_challenge_methods_supported": ["S256"]})
        if u.path == "/jwks.json":
            jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
            return self._json({"keys": [{**jwk, "kid": KID, "use": "sig", "alg": "RS256"}]})
        if u.path == "/authorize":
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            if q.get("response_type") != "code" or q.get("client_id") != CFG["client_id"] or q.get("code_challenge_method") != "S256" \
                    or not q.get("code_challenge") or not q.get("redirect_uri") or not q.get("state"):
                return self._json({"error": "invalid_request"}, 400)
            code = secrets.token_urlsafe(24)
            with LOCK:
                CODES[code] = {"challenge": q["code_challenge"], "redirect_uri": q["redirect_uri"], "nonce": q.get("nonce", ""), "exp": time.time() + 60}
            self.send_response(302)
            self.send_header("Location", q["redirect_uri"] + "?" + urlencode({"code": code, "state": q["state"]}))
            self.end_headers()
            return None
        return self._json({"error": "not_found"}, 404)

    def do_POST(self):  # noqa: N802
        if urlparse(self.path).path != "/token":
            return self._json({"error": "not_found"}, 404)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers.get("content-length", 0))).decode()).items()}
        with LOCK:
            c = CODES.pop(form.get("code", ""), None)      # single use
        if not c or c["exp"] < time.time() or form.get("redirect_uri") != c["redirect_uri"] or form.get("client_id") != CFG["client_id"]:
            return self._json({"error": "invalid_grant"}, 400)
        if b64url(hashlib.sha256(form.get("code_verifier", "").encode()).digest()) != c["challenge"]:
            return self._json({"error": "invalid_grant", "error_description": "PKCE verification failed"}, 400)
        now = int(time.time())
        token = jwt.encode({"iss": CFG["issuer"], "aud": CFG["client_id"], "sub": "mock-user-1", "email": CFG["email"], "email_verified": True,
                            "groups": CFG["groups"], "nonce": c["nonce"], "iat": now, "exp": now + 900}, KEY, algorithm="RS256", headers={"kid": KID})
        return self._json({"id_token": token, "access_token": secrets.token_urlsafe(16), "token_type": "Bearer", "expires_in": 900})  # nosec B105 - OAuth token type label, not a password


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18200)
    ap.add_argument("--email", default="ana@corp.example")
    ap.add_argument("--groups", default="sg-admins")
    ap.add_argument("--client-id", default="dashboard-client")
    a = ap.parse_args()
    CFG.update(issuer=f"http://127.0.0.1:{a.port}", email=a.email, groups=a.groups.split(","), client_id=a.client_id)
    print(f"mock IdP (DEV ONLY) issuer={CFG['issuer']} client_id={a.client_id} user={a.email} groups={CFG['groups']}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", a.port), H).serve_forever()


if __name__ == "__main__":
    main()
