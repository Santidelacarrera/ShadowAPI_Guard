"""Single sign-on: accept OpenID Connect ID tokens from a tenant's identity provider as dashboard/API credentials.

The browser performs the authorisation-code + PKCE flow against the IdP (a public client: no secret) and sends the
resulting ID token as a Bearer credential. This module only *validates* it; it never talks to users or stores tokens.

Strictness (each one is a test):
  * only asymmetric algorithms (RS256, ES256) are accepted and the header is checked BEFORE any key is fetched, so
    `alg: none` and the classic RS256->HS256 key-confusion attack never reach signature code;
  * issuer must equal the tenant's configured issuer and the audience must contain its client id: a token minted for
    another application, another IdP or another tenant is refused;
  * `exp` is mandatory (60 s leeway), `nbf`/`iat` are honoured, tokens larger than 8 KiB are refused outright;
  * the JWKS is fetched only from the configured `https` URL on the issuer's own host, with a timeout and a size cap,
    cached for 10 minutes and refreshed at most once a minute when an unknown `kid` shows up (no fetch amplification);
  * roles come only from the configured claim through an explicit mapping; `ci` can never be granted this way and an
    authenticated user without a mapped group gets NOTHING (default role is opt-in).
"""
import threading
import time
from typing import Any
from urllib.parse import urlparse

import httpx
import jwt

from .security import ROLE_RANK

ALLOWED_ALGS = ["RS256", "ES256"]
MAX_TOKEN_BYTES = 8192
LEEWAY = 60
JWKS_TTL = 600
JWKS_MIN_REFRESH = 60
JWKS_MAX_BYTES = 256 * 1024

_lock = threading.Lock()
_cache: dict[str, tuple[float, float, dict[str, dict]]] = {}   # url -> (fetched_at, last_refresh_attempt, {kid: jwk})


class OIDCConfigError(ValueError):
    pass


def validate_config(cfg: dict, allow_loopback_http: bool = False) -> dict:
    """Normalise and validate a tenant's OIDC settings (raises OIDCConfigError)."""
    allowed = {"issuer", "audience", "jwks_url", "role_claim", "role_map", "default_role", "enabled"}
    extra = set(cfg) - allowed
    if extra:
        raise OIDCConfigError(f"unexpected fields: {sorted(extra)}")
    issuer, jwks_url = str(cfg.get("issuer", "")).rstrip("/"), str(cfg.get("jwks_url", ""))
    audience = str(cfg.get("audience", ""))
    for name, u in (("issuer", issuer), ("jwks_url", jwks_url)):
        p = urlparse(u)
        loopback = allow_loopback_http and p.scheme == "http" and p.hostname in ("localhost", "127.0.0.1")
        if (p.scheme != "https" and not loopback) or not p.hostname or p.username or p.password:
            raise OIDCConfigError(f"{name} must be an https URL without credentials")
    if urlparse(issuer).hostname != urlparse(jwks_url).hostname:
        raise OIDCConfigError("jwks_url must be on the issuer's own host (the server will fetch it)")
    if not audience or len(audience) > 256:
        raise OIDCConfigError("audience (the client id) is required")
    role_map = cfg.get("role_map") or {}
    if not isinstance(role_map, dict) or not role_map or len(role_map) > 100:
        raise OIDCConfigError("role_map must map at least one IdP group to a role")
    for group, role in role_map.items():
        if not isinstance(group, str) or not group or role not in ROLE_RANK:
            raise OIDCConfigError("role_map values must be viewer, analyst or admin (ci cannot be granted through SSO)")
    default = cfg.get("default_role")
    if default is not None and default not in ROLE_RANK:
        raise OIDCConfigError("default_role must be viewer, analyst, admin or null")
    claim = str(cfg.get("role_claim", "groups"))
    if not claim or len(claim) > 64:
        raise OIDCConfigError("role_claim is malformed")
    return {"issuer": issuer, "audience": audience, "jwks_url": jwks_url, "role_claim": claim, "role_map": role_map,
            "default_role": default, "enabled": bool(cfg.get("enabled", True))}


def looks_like_jwt(token: str) -> bool:
    return token.count(".") == 2 and token.startswith("eyJ") and len(token) <= MAX_TOKEN_BYTES


def _fetch_jwks(url: str) -> dict[str, dict]:
    """Network fetch (replaceable in tests). Returns {kid: jwk}."""
    with httpx.Client(timeout=5.0, follow_redirects=False) as c:
        r = c.get(url, headers={"Accept": "application/json"})
        r.raise_for_status()
        if len(r.content) > JWKS_MAX_BYTES:
            raise ValueError("JWKS too large")
        keys = r.json().get("keys", [])
    return {k["kid"]: k for k in keys if isinstance(k, dict) and k.get("kid") and k.get("kty") in ("RSA", "EC")}


def _key_for(url: str, kid: str) -> Any | None:
    now = time.time()
    with _lock:
        fetched, last_try, keys = _cache.get(url, (0.0, 0.0, {}))
        fresh = now - fetched < JWKS_TTL
        if kid in keys and fresh:
            return jwt.PyJWK.from_dict(keys[kid]).key
        if now - last_try < JWKS_MIN_REFRESH and keys:
            return jwt.PyJWK.from_dict(keys[kid]).key if kid in keys else None   # refreshed very recently: do not hammer the IdP
        _cache[url] = (fetched, now, keys)
    try:
        new = _fetch_jwks(url)
    except Exception:       # IdP down or garbage: fail closed, keep serving cached keys for known kids
        return jwt.PyJWK.from_dict(keys[kid]).key if kid in keys and now - fetched < JWKS_TTL * 6 else None
    with _lock:
        _cache[url] = (now, now, new)
    return jwt.PyJWK.from_dict(new[kid]).key if kid in new else None


def reset_cache() -> None:
    with _lock:
        _cache.clear()


def authenticate(cfg: dict, token: str) -> tuple[str, str] | None:
    """Validate `token` against a tenant's (already validated) OIDC config. Returns (role, actor) or None."""
    ident = identify(cfg, token)
    return (ident["role"], ident["actor"]) if ident and ident["role"] else None


def identify(cfg: dict, token: str) -> dict | None:
    """Like `authenticate` but also returns the subject and e-mail (needed to check the SCIM directory)."""
    if not cfg or not cfg.get("enabled") or not looks_like_jwt(token):
        return None
    try:
        header = jwt.get_unverified_header(token)
    except jwt.PyJWTError:
        return None
    if header.get("alg") not in ALLOWED_ALGS or not isinstance(header.get("kid"), str):
        return None       # before any key lookup: no `none`, no HS*, no key confusion
    key = _key_for(cfg["jwks_url"], header["kid"])
    if key is None:
        return None
    try:
        claims = jwt.decode(token, key, algorithms=ALLOWED_ALGS, audience=cfg["audience"], issuer=cfg["issuer"], leeway=LEEWAY,
                            options={"require": ["exp", "iss", "aud", "sub"], "verify_signature": True})
    except jwt.PyJWTError:
        return None
    role = map_role(cfg, claims)       # may be None: with SCIM group roles the role comes from the directory instead
    email = claims.get("email") if isinstance(claims.get("email"), str) and claims.get("email_verified") is not False else None
    who = email or claims["sub"]
    return {"role": role, "actor": f"oidc:{str(who)[:120]}", "sub": str(claims["sub"])[:256], "email": email}


def map_role(cfg: dict, claims: dict) -> str | None:
    raw = claims.get(cfg["role_claim"])
    groups = [raw] if isinstance(raw, str) else [g for g in raw if isinstance(g, str)] if isinstance(raw, list) else []
    roles = [cfg["role_map"][g] for g in groups if g in cfg["role_map"]]
    if roles:
        return max(roles, key=lambda r: ROLE_RANK[r])      # several groups: the most privileged wins (explicitly mapped only)
    return cfg.get("default_role")


def public_config(cfg: dict | None) -> dict | None:
    """What a browser needs to start the PKCE flow. No secrets exist in a public-client setup."""
    if not cfg or not cfg.get("enabled"):
        return None
    return {"issuer": cfg["issuer"], "client_id": cfg["audience"]}

