"""Enterprise identity: SAML 2.0 login, SCIM 2.0 provisioning, and the admin endpoints that configure them."""
import json
import logging
import uuid
import re
from datetime import timedelta
from typing import Annotated, Any
from urllib.parse import parse_qs, quote, urlencode

from fastapi import APIRouter, Depends, Header, HTTPException, Path, Query, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError

from .. import db
from ..config import settings
from . import directory, models, oidc, plans, saml
from .security import ROLE_RANK, TenantCtx, require
from .store import audit, get_tenant, iso, jloads, utcnow

log = logging.getLogger("saas.sso")
TENANT = r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$"
admin_router = APIRouter(prefix="/v1", tags=["sso"])
auth_router = APIRouter(prefix="/v1/auth", tags=["auth"])
scim_router = APIRouter(prefix="/v1/tenants/{tenant_id}/scim/v2", tags=["scim"])

SCIM_USER = "urn:ietf:params:scim:schemas:core:2.0:User"
SCIM_LIST = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
SCIM_ERROR = "urn:ietf:params:scim:api:messages:2.0:Error"
SCIM_PATCH = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
SCIM_MEDIA = "application/scim+json"
MAX_SCIM_BODY = 256 * 1024


def _save_settings(tenant_id: str, mutate) -> None:
    with db.get_engine().begin() as c:
        row = c.execute(select(models.tenants.c.settings).where(models.tenants.c.id == tenant_id)).first()
        cur = jloads(row.settings if row else "{}", {})
        mutate(cur)
        c.execute(update(models.tenants).where(models.tenants.c.id == tenant_id).values(settings=json.dumps(cur, sort_keys=True)))


# ====================================================================================================================
#  SAML configuration (admin) and login flow (public)
# ====================================================================================================================

class SAMLIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    idp_entity_id: str = Field(max_length=300)
    sso_url: str = Field(max_length=500)
    idp_certs: list[str] = Field(min_length=1, max_length=3, description="PEM certificates of the IdP signing key(s); several allow rotation")
    slo_url: str | None = Field(default=None, max_length=500, description="https://<control-plane>/v1/auth/saml/<tenant>/slo: enables IdP-initiated single logout")
    idp_slo_url: str | None = Field(default=None, max_length=500, description="the logout endpoint of the IdP: used to answer LogoutRequests and for SP-initiated logout")
    sp_entity_id: str = Field(max_length=300)
    acs_url: str = Field(max_length=500, description="https://<control-plane>/v1/auth/saml/<tenant>/acs")
    role_attribute: str = Field(default="groups", max_length=300)
    role_map: dict[str, str]
    default_role: str | None = None
    enabled: bool = True
    return_url: str = Field(max_length=500, description="where the dashboard lives; the session token is returned there in the URL fragment")


@admin_router.put("/tenants/{tenant_id}/integrations/saml")
def put_saml(o: SAMLIn, ctx: TenantCtx = Depends(require("admin", "sso"))) -> dict:
    try:
        cfg = saml.validate_config(o.model_dump(), settings.oidc_allow_insecure_loopback)
    except saml.SAMLConfigError as e:
        raise HTTPException(422, str(e)) from None
    _save_settings(ctx.tenant_id, lambda cur: cur.__setitem__("saml", cfg))
    audit(ctx.tenant_id, ctx.actor, "integration.saml.set", cfg["idp_entity_id"], {"sp": cfg["sp_entity_id"], "certs": len(cfg["idp_certs"]), "groups": sorted(cfg["role_map"])})
    return cfg


@admin_router.get("/tenants/{tenant_id}/integrations/saml")
def get_saml(ctx: TenantCtx = Depends(require("admin", "sso"))) -> dict:
    return jloads((get_tenant(ctx.tenant_id) or {}).get("settings"), {}).get("saml") or {"enabled": False}


@admin_router.delete("/tenants/{tenant_id}/integrations/saml")
def delete_saml(ctx: TenantCtx = Depends(require("admin", "sso"))) -> dict:
    _save_settings(ctx.tenant_id, lambda cur: cur.pop("saml", None))
    n = directory.revoke_all_sessions(ctx.tenant_id)
    audit(ctx.tenant_id, ctx.actor, "integration.saml.remove", "", {"sessions_revoked": n})
    return {"enabled": False, "sessions_revoked": n}


def _saml_cfg(tenant_id: str) -> tuple[dict, dict]:
    t = get_tenant(tenant_id)
    cfg = jloads((t or {}).get("settings"), {}).get("saml") if t else None
    if not t or t["status"] != "active" or not plans.has_feature(t["plan"], "sso") or not cfg or not cfg.get("enabled"):
        raise HTTPException(404, "single sign-on is not configured")      # unknown / suspended / unconfigured look the same
    return t, cfg


@auth_router.get("/sso/methods")
def sso_methods(tenant: Annotated[str, Query(pattern=TENANT)]) -> dict:
    """What the login page can offer for a tenant (no secrets)."""
    t = get_tenant(tenant)
    ok = bool(t and t["status"] == "active" and plans.has_feature(t["plan"], "sso"))
    s = jloads(t.get("settings"), {}) if t and ok else {}
    o, sm = oidc.public_config(s.get("oidc")), saml.public_summary(s.get("saml"))
    if not o and not sm:
        raise HTTPException(404, "single sign-on is not configured")
    return {"oidc": o, "saml": {"login_url": f"/v1/auth/saml/{tenant}/login"} if sm else None}


@auth_router.get("/saml/{tenant_id}/metadata")
def saml_metadata(tenant_id: Annotated[str, Path(pattern=TENANT)]) -> Response:
    _, cfg = _saml_cfg(tenant_id)
    return Response(saml.metadata_xml(cfg), media_type="application/samlmetadata+xml")


@auth_router.get("/saml/{tenant_id}/login")
def saml_login(tenant_id: Annotated[str, Path(pattern=TENANT)]) -> RedirectResponse:
    _, cfg = _saml_cfg(tenant_id)
    rid = saml.new_request_id()
    if not directory.remember_request(tenant_id, rid):
        raise HTTPException(429, "too many pending logins; try again shortly", headers={"Retry-After": "60"})
    return RedirectResponse(saml.build_authn_request(cfg, rid, utcnow()), status_code=302, headers={"Cache-Control": "no-store"})


def _deny(tenant_id: str, reason: str, status: int = 401) -> HTTPException:
    log.warning("saml login refused tenant=%s reason=%s", tenant_id, reason)      # reason tag only; never assertion contents
    return HTTPException(status, "sign-in refused")


@auth_router.post("/saml/{tenant_id}/acs")
async def saml_acs(tenant_id: Annotated[str, Path(pattern=TENANT)], request: Request) -> Response:
    tenant, cfg = _saml_cfg(tenant_id)
    if not request.headers.get("content-type", "").lower().startswith("application/x-www-form-urlencoded"):
        raise _deny(tenant_id, "content_type", 415)
    body = await request.body()
    if len(body) > 400 * 1024:
        raise _deny(tenant_id, "too_large", 413)
    form = parse_qs(body.decode("ascii", "replace"), keep_blank_values=True, max_num_fields=10)
    values = form.get("SAMLResponse", [])
    if len(values) != 1:
        raise _deny(tenant_id, "missing_response", 400)
    now = utcnow()
    try:
        a = saml.verify_response(cfg, values[0], now)
    except saml.SAMLError as e:
        raise _deny(tenant_id, e.reason) from None
    except Exception:                      # a parser/library surprise is a refusal, never a 500 that leaks details
        log.exception("saml verification crashed tenant=%s", tenant_id)
        raise _deny(tenant_id, "internal") from None
    # solicited only: the response must answer an AuthnRequest this service issued, once
    if not directory.consume_request(tenant_id, a.in_response_to):
        raise _deny(tenant_id, "unknown_request")
    if not directory.remember_assertion(tenant_id, a.assertion_id, a.not_on_or_after + saml.SKEW):
        raise _deny(tenant_id, "replay")
    allowed, user_id = directory.admit(tenant, a.name_id, a.email)
    if not allowed:
        raise _deny(tenant_id, "not_provisioned", 403)
    role = directory.effective_role(tenant, user_id, saml.map_role(cfg, a.groups))
    if role is None:
        raise _deny(tenant_id, "no_mapped_group", 403)
    hours = min(max(settings.sso_session_hours, 1), 24 * 7)
    token, expires = directory.issue_session(tenant_id, user_id, role, f"saml:{(a.email or a.name_id)[:120]}", timedelta(hours=hours), a.session_not_on_or_after,
                                              subject=a.name_id)
    audit(tenant_id, f"saml:{(a.email or a.name_id)[:120]}", "sso.saml.login", "", {"role": role})
    frag = urlencode({"sso_token": token, "tenant": tenant_id, "expires": iso(expires)}, quote_via=quote)
    return RedirectResponse(f'{cfg["return_url"]}#{frag}', status_code=303, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


@auth_router.post("/logout")
def logout(authorization: str = Header(default="")) -> dict:
    """End the caller session. For a SAML session whose tenant configured `idp_slo_url`, also return the IdP logout URL
    (a LogoutRequest in redirect binding) so the browser can end the IdP session too (SP-initiated single logout)."""
    scheme, _, tok = authorization.partition(" ")
    out: dict[str, Any] = {"ok": True}
    if scheme.lower() == "bearer" and tok.startswith("sas_"):
        tok = tok.strip()
        subject = directory.session_subject(tok)
        with db.get_engine().connect() as c:
            row = c.execute(select(models.sso_sessions.c.tenant_id).where(models.sso_sessions.c.token_hash == directory.digest(tok))).first()
        directory.revoke_session(tok)
        if row and subject:
            t = get_tenant(row.tenant_id)
            cfg = jloads((t or {}).get("settings"), {}).get("saml") if t else None
            if cfg and cfg.get("enabled") and cfg.get("idp_slo_url"):
                out["idp_logout_url"] = saml.build_logout_request(cfg, subject, utcnow())
    return out


@auth_router.post("/saml/{tenant_id}/slo")
async def saml_slo(tenant_id: Annotated[str, Path(pattern=TENANT)], request: Request) -> Response:
    """IdP-initiated single logout (POST binding, signed LogoutRequest): ends every session of that NameID immediately."""
    _, cfg = _saml_cfg(tenant_id)
    if not cfg.get("slo_url"):
        raise HTTPException(404, "single sign-on is not configured")
    if not request.headers.get("content-type", "").lower().startswith("application/x-www-form-urlencoded"):
        raise _deny(tenant_id, "slo_content_type", 415)
    body = await request.body()
    if len(body) > 400 * 1024:
        raise _deny(tenant_id, "slo_too_large", 413)
    form = parse_qs(body.decode("ascii", "replace"), keep_blank_values=True, max_num_fields=10)
    values = form.get("SAMLRequest", [])
    if len(values) != 1:
        raise _deny(tenant_id, "slo_missing_request", 400)
    now = utcnow()
    try:
        lr = saml.verify_logout_request(cfg, values[0], now)
    except saml.SAMLError as e:
        raise _deny(tenant_id, "slo_" + e.reason) from None
    except Exception:
        log.exception("saml logout verification crashed tenant=%s", tenant_id)
        raise _deny(tenant_id, "slo_internal") from None
    if not directory.remember_assertion(tenant_id, "slo:" + lr.request_id, lr.not_on_or_after + saml.SKEW):
        raise _deny(tenant_id, "slo_replay")
    n = directory.revoke_subject_sessions(tenant_id, lr.name_id)
    audit(tenant_id, "saml-idp", "sso.saml.logout", lr.name_id[:120], {"sessions_revoked": n})
    relay: str | None = (form.get("RelayState") or [None])[0]  # type: ignore[list-item]
    if cfg.get("idp_slo_url"):
        return RedirectResponse(saml.build_logout_response(cfg, lr.request_id, now, relay[:80] if relay else None), status_code=302,
                                headers={"Cache-Control": "no-store"})
    return Response(status_code=200, content=json.dumps({"ok": True, "sessions_revoked": n}), media_type="application/json")


# ====================================================================================================================
#  SCIM 2.0 (RFC 7643/7644), Users only
# ====================================================================================================================

@admin_router.get("/tenants/{tenant_id}/integrations/scim")
def get_scim(ctx: TenantCtx = Depends(require("admin", "sso"))) -> dict:
    t = get_tenant(ctx.tenant_id)
    st = directory.scim_state(t)
    with db.get_engine().connect() as c:
        users = directory.count_users(c, ctx.tenant_id)
    return {"enabled": bool(st.get("enabled")), "token_created_at": st.get("token_created_at"), "users": users,
            "group_roles": st.get("group_roles") or {},
            "base_url": f"/v1/tenants/{ctx.tenant_id}/scim/v2"}


@admin_router.post("/tenants/{tenant_id}/integrations/scim/token")
def rotate_scim_token(ctx: TenantCtx = Depends(require("admin", "sso"))) -> dict:
    """Enable SCIM (or rotate its bearer token). While enabled, SSO logins require a provisioned, active user."""
    token, h = directory.new_scim_token()
    def mutate(cur: dict) -> None:
        keep = (cur.get("scim") or {}).get("group_roles")       # rotating the token must not silently drop the role mapping
        cur["scim"] = {"enabled": True, "token_hash": h, "token_created_at": iso(utcnow()), **({"group_roles": keep} if keep else {})}
    _save_settings(ctx.tenant_id, mutate)
    audit(ctx.tenant_id, ctx.actor, "integration.scim.token")
    return {"enabled": True, "token": token, "base_url": f"/v1/tenants/{ctx.tenant_id}/scim/v2",
            "note": "store the token now: it cannot be shown again. SSO logins now require a user provisioned over SCIM."}


@admin_router.delete("/tenants/{tenant_id}/integrations/scim")
def disable_scim(ctx: TenantCtx = Depends(require("admin", "sso"))) -> dict:
    """Disable SCIM: the token stops working and SSO returns to just-in-time admission (users are kept)."""
    _save_settings(ctx.tenant_id, lambda cur: cur.pop("scim", None))
    audit(ctx.tenant_id, ctx.actor, "integration.scim.disable")
    return {"enabled": False}


def _scim_err(status: int, detail: str, scim_type: str | None = None) -> JSONResponse:
    body: dict[str, Any] = {"schemas": [SCIM_ERROR], "status": str(status), "detail": detail}
    if scim_type:
        body["scimType"] = scim_type
    return JSONResponse(body, status_code=status, media_type=SCIM_MEDIA, headers={"Cache-Control": "no-store"})


def scim_auth(tenant_id: str = Path(pattern=TENANT), authorization: str = Header(default="")) -> dict:
    scheme, _, tok = authorization.partition(" ")
    t = get_tenant(tenant_id)
    ok = bool(t and t["status"] == "active" and plans.has_feature(t["plan"], "sso") and scheme.lower() == "bearer"
              and directory.scim_token_ok(t, tok.strip()))
    if not ok:
        raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})
    if t is None:
        raise HTTPException(401, "unauthorized", headers={"WWW-Authenticate": "Bearer"})
    return t


scim_auth.authz = {"kind": "scim"}  # type: ignore[attr-defined]


def _resource(tenant_id: str, u: dict) -> dict:
    r: dict[str, Any] = {"schemas": [SCIM_USER], "id": u["user_id"], "userName": u["user_name"], "displayName": u["display_name"],
                         "active": bool(u["active"]),
                         "meta": {"resourceType": "User", "created": iso(u["created_at"]), "lastModified": iso(u["updated_at"]),
                                  "location": f"/v1/tenants/{tenant_id}/scim/v2/Users/{u['user_id']}"}}
    if u.get("external_id"):
        r["externalId"] = u["external_id"]
    return r


def _boolish(v: Any) -> bool:
    if isinstance(v, bool):
        return v
    if isinstance(v, str) and v.lower() in ("true", "false"):
        return v.lower() == "true"          # Azure AD sends "True"/"False" as strings
    raise ValueError("active must be a boolean")


def _clean_name(v: Any) -> str:
    if not isinstance(v, str) or not v.strip() or len(v) > 256 or re.search(r"[\x00-\x1f\x7f]", v):
        raise ValueError("userName must be a non-empty string of at most 256 characters")
    return v.strip()


async def _body(request: Request) -> dict:
    raw = await request.body()
    if len(raw) > MAX_SCIM_BODY:
        raise HTTPException(413, "body too large")
    try:
        data = json.loads(raw or b"{}")
    except ValueError:
        raise HTTPException(400, "invalid JSON") from None
    if not isinstance(data, dict):
        raise HTTPException(400, "body must be a JSON object")
    return data


def _json(body: dict, status: int = 200, **headers) -> JSONResponse:
    return JSONResponse(body, status_code=status, media_type=SCIM_MEDIA, headers={"Cache-Control": "no-store", **headers})


@scim_router.get("/ServiceProviderConfig")
def sp_config(t: dict = Depends(scim_auth)) -> JSONResponse:
    return _json({"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"], "patch": {"supported": True},
                  "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0}, "filter": {"supported": True, "maxResults": 200},
                  "changePassword": {"supported": False}, "sort": {"supported": False}, "etag": {"supported": False},
                  "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer token", "description": "Per-tenant SCIM bearer token", "primary": True}]})


@scim_router.get("/ResourceTypes")
def resource_types(t: dict = Depends(scim_auth)) -> JSONResponse:
    return _json({"schemas": [SCIM_LIST], "totalResults": 2, "Resources": [
        {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "User", "name": "User", "endpoint": "/Users", "schema": SCIM_USER},
        {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": SCIM_GROUP}]})


@scim_router.get("/Users")
def list_users(tenant_id: str = Path(pattern=TENANT), t: dict = Depends(scim_auth), filter: str | None = Query(default=None, max_length=300),
               startIndex: int = Query(default=1, ge=1, le=10_000_000), count: int = Query(default=100, ge=0, le=200)) -> JSONResponse:
    uq = select(models.sso_users).where(models.sso_users.c.tenant_id == tenant_id)
    if filter:
        m = re.fullmatch(r'\s*(userName|externalId)\s+eq\s+"([^"\\]{1,256})"\s*', filter, re.I)
        if not m:
            return _scim_err(400, "only the filters 'userName eq \"...\"' and 'externalId eq \"...\"' are supported", "invalidFilter")
        if m.group(1).lower() == "username":
            uq = uq.where(models.sso_users.c.user_name == directory.norm_name(m.group(2)))
        else:
            uq = uq.where(models.sso_users.c.external_id == m.group(2))
    with db.get_engine().connect() as c:
        total = c.execute(select(func.count()).select_from(uq.subquery())).scalar() or 0
        rows = c.execute(uq.order_by(models.sso_users.c.created_at, models.sso_users.c.user_id).offset(startIndex - 1).limit(count)).fetchall()
    return _json({"schemas": [SCIM_LIST], "totalResults": total, "startIndex": startIndex, "itemsPerPage": len(rows),
                  "Resources": [_resource(tenant_id, dict(r._mapping)) for r in rows]})


@scim_router.post("/Users")
async def create_user(request: Request, tenant_id: str = Path(pattern=TENANT), t: dict = Depends(scim_auth)) -> JSONResponse:
    data = await _body(request)
    try:
        name = _clean_name(data.get("userName"))
        active = _boolish(data["active"]) if "active" in data else True
    except ValueError as e:
        return _scim_err(400, str(e), "invalidValue")
    ext = data.get("externalId")
    if ext is not None and (not isinstance(ext, str) or len(ext) > 256):
        return _scim_err(400, "externalId must be a string of at most 256 characters", "invalidValue")
    disp = str(data.get("displayName")) if isinstance(data.get("displayName"), str) else ""
    try:
        with db.get_engine().begin() as c:
            if directory.count_users(c, tenant_id) >= directory.MAX_USERS_PER_TENANT:
                return _scim_err(409, "user limit reached", "tooMany")
            if directory.find_by_name(c, tenant_id, name):
                return _scim_err(409, "userName already exists", "uniqueness")
            u = directory.create_user(c, tenant_id, name, ext, disp, active)
    except IntegrityError:
        return _scim_err(409, "userName already exists", "uniqueness")
    audit(tenant_id, "scim", "scim.user.create", u["user_name"], {"active": active})
    return _json(_resource(tenant_id, u), 201, Location=f"/v1/tenants/{tenant_id}/scim/v2/Users/{u['user_id']}")


def _get_user(tenant_id: str, uid: str) -> dict | None:
    with db.get_engine().connect() as c:
        return directory.find_by_id(c, tenant_id, uid)


@scim_router.get("/Users/{user_id}")
def get_user(user_id: Annotated[str, Path(max_length=64)], tenant_id: str = Path(pattern=TENANT), t: dict = Depends(scim_auth)) -> JSONResponse:
    u = _get_user(tenant_id, user_id)
    return _json(_resource(tenant_id, u)) if u else _scim_err(404, "user not found")


def _apply(tenant_id: str, uid: str, changes: dict[str, Any]) -> JSONResponse:
    """Write validated attribute changes; deactivation revokes the user's sessions in the same transaction."""
    changes = dict(changes)
    try:
        with db.get_engine().begin() as c:
            u = directory.find_by_id(c, tenant_id, uid)
            if not u:
                return _scim_err(404, "user not found")
            if "user_name" in changes:
                other = directory.find_by_name(c, tenant_id, changes["user_name"])
                if other and other["user_id"] != uid:
                    return _scim_err(409, "userName already exists", "uniqueness")
                if directory.norm_name(changes["user_name"]) != u["user_name"]:
                    changes["subject"] = None       # a renamed identity must prove itself again
                changes["user_name"] = directory.norm_name(changes["user_name"])
            if changes:
                c.execute(update(models.sso_users).where(models.sso_users.c.tenant_id == tenant_id, models.sso_users.c.user_id == uid)
                          .values(**changes, updated_at=utcnow()))
            revoked = 0
            if changes.get("active") is False and u["active"]:
                revoked = directory.revoke_user_sessions(c, tenant_id, uid)
            fresh = directory.find_by_id(c, tenant_id, uid)
    except IntegrityError:
        return _scim_err(409, "userName already exists", "uniqueness")
    if changes.get("active") is False:
        audit(tenant_id, "scim", "scim.user.deactivate", u["user_name"], {"sessions_revoked": revoked})
    elif changes:
        audit(tenant_id, "scim", "scim.user.update", u["user_name"], {"fields": sorted(k for k in changes if k != "subject")})
    if fresh is None:
        return _scim_err(404, "user not found")
    return _json(_resource(tenant_id, fresh))


@scim_router.put("/Users/{user_id}")
async def replace_user(user_id: Annotated[str, Path(max_length=64)], request: Request, tenant_id: str = Path(pattern=TENANT), t: dict = Depends(scim_auth)) -> JSONResponse:
    data = await _body(request)
    try:
        ch: dict[str, Any] = {"user_name": _clean_name(data.get("userName")), "active": _boolish(data["active"]) if "active" in data else True}
    except ValueError as e:
        return _scim_err(400, str(e), "invalidValue")
    ext, disp = data.get("externalId"), data.get("displayName")
    ch["external_id"] = ext if isinstance(ext, str) and len(ext) <= 256 else None
    ch["display_name"] = disp[:256] if isinstance(disp, str) else ""
    return _apply(tenant_id, user_id, ch)


@scim_router.patch("/Users/{user_id}")
async def patch_user(user_id: Annotated[str, Path(max_length=64)], request: Request, tenant_id: str = Path(pattern=TENANT), t: dict = Depends(scim_auth)) -> JSONResponse:
    data = await _body(request)
    ops = data.get("Operations")
    if not isinstance(ops, list) or not ops or len(ops) > 50:
        return _scim_err(400, "Operations must be a non-empty list (max 50)", "invalidSyntax")
    fields = {"active": "active", "username": "user_name", "displayname": "display_name", "externalid": "external_id"}
    changes: dict[str, Any] = {}
    try:
        for op in ops:
            if not isinstance(op, dict) or str(op.get("op", "")).lower() not in ("add", "replace", "remove"):
                return _scim_err(400, "unsupported operation", "invalidSyntax")
            kind, path, value = str(op["op"]).lower(), op.get("path"), op.get("value")
            pairs = [(str(path), value)] if path else (list(value.items()) if isinstance(value, dict) else [])
            for key, val in pairs:
                col = fields.get(key.lower())
                if col is None:
                    continue                           # attributes this service does not store are accepted and ignored
                if kind == "remove":
                    if col == "active" or col == "user_name":
                        return _scim_err(400, f"{key} cannot be removed", "mutability")
                    changes[col] = None if col == "external_id" else ""
                elif col == "active":
                    changes[col] = _boolish(val)
                elif col == "user_name":
                    changes[col] = _clean_name(val)
                elif col == "external_id":
                    changes[col] = val if isinstance(val, str) and len(val) <= 256 else None
                else:
                    changes[col] = val[:256] if isinstance(val, str) else ""
    except ValueError as e:
        return _scim_err(400, str(e), "invalidValue")
    return _apply(tenant_id, user_id, changes)


@scim_router.delete("/Users/{user_id}")
def delete_user(user_id: Annotated[str, Path(max_length=64)], tenant_id: str = Path(pattern=TENANT), t: dict = Depends(scim_auth)) -> Response:
    with db.get_engine().begin() as c:
        u = directory.find_by_id(c, tenant_id, user_id)
        if not u:
            return _scim_err(404, "user not found")
        revoked = directory.revoke_user_sessions(c, tenant_id, user_id)
        c.execute(delete(models.sso_group_members).where(models.sso_group_members.c.tenant_id == tenant_id, models.sso_group_members.c.user_id == user_id))
        c.execute(delete(models.sso_users).where(models.sso_users.c.tenant_id == tenant_id, models.sso_users.c.user_id == user_id))
    audit(tenant_id, "scim", "scim.user.delete", u["user_name"], {"sessions_revoked": revoked})
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


# ---- SCIM Groups: provisioned groups can decide roles -----------------------------------------------------------------------------

SCIM_GROUP = "urn:ietf:params:scim:schemas:core:2.0:Group"
MAX_GROUPS = 5000
MAX_MEMBERS = 10_000


class GroupRolesIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role_map: dict[str, str] = Field(description="SCIM group displayName -> viewer | analyst | admin ({} turns it off)")


@admin_router.put("/tenants/{tenant_id}/integrations/scim/group-roles")
def put_group_roles(o: GroupRolesIn, ctx: TenantCtx = Depends(require("admin", "sso"))) -> dict:
    """Make SCIM groups the source of truth for roles. With a non-empty map, a user with no mapped group gets NO access, whatever
    the IdP claim says; `ci` cannot be granted. Takes effect on the next request of every SSO user."""
    if len(o.role_map) > 200 or any((not isinstance(g, str)) or not g or len(g) > 256 or r not in ROLE_RANK for g, r in o.role_map.items()):
        raise HTTPException(422, "role_map values must be viewer, analyst or admin (ci cannot be granted through SSO)")
    if not directory.scim_enabled(get_tenant(ctx.tenant_id)):
        raise HTTPException(409, "enable SCIM first (POST /integrations/scim/token)")

    def mutate(cur: dict) -> None:
        cur.setdefault("scim", {})["group_roles"] = o.role_map
    _save_settings(ctx.tenant_id, mutate)
    audit(ctx.tenant_id, ctx.actor, "integration.scim.group_roles", "", {"groups": sorted(o.role_map)})
    return {"role_map": o.role_map}


def _group_resource(tenant_id: str, g: dict, members: list[str]) -> dict:
    r: dict[str, Any] = {"schemas": [SCIM_GROUP], "id": g["group_id"], "displayName": g["display_name"],
                         "members": [{"value": m, "$ref": f"/v1/tenants/{tenant_id}/scim/v2/Users/{m}"} for m in members],
                         "meta": {"resourceType": "Group", "created": iso(g["created_at"]), "lastModified": iso(g["updated_at"]),
                                  "location": f"/v1/tenants/{tenant_id}/scim/v2/Groups/{g['group_id']}"}}
    if g.get("external_id"):
        r["externalId"] = g["external_id"]
    return r


def _members_of(conn, tenant_id: str, gid: str) -> list[str]:
    return [r.user_id for r in conn.execute(select(models.sso_group_members.c.user_id).where(
        models.sso_group_members.c.tenant_id == tenant_id, models.sso_group_members.c.group_id == gid).order_by(models.sso_group_members.c.user_id))]


def _member_ids(conn, tenant_id: str, raw: Any) -> list[str]:
    """Validate a SCIM `members` value: every member must be an existing user of THIS tenant."""
    if not isinstance(raw, list) or len(raw) > MAX_MEMBERS:
        raise ValueError("members must be a list")
    ids = []
    for m in raw:
        v = m.get("value") if isinstance(m, dict) else None
        if not isinstance(v, str) or len(v) > 64:
            raise ValueError("every member needs a string 'value' (the user id)")
        ids.append(v)
    ids = list(dict.fromkeys(ids))
    if ids:
        found = {r.user_id for r in conn.execute(select(models.sso_users.c.user_id).where(
            models.sso_users.c.tenant_id == tenant_id, models.sso_users.c.user_id.in_(ids)))}
        if found != set(ids):
            raise ValueError("unknown member: users must be provisioned first, in this tenant")
    return ids


def _set_members(conn, tenant_id: str, gid: str, ids: list[str]) -> None:
    conn.execute(delete(models.sso_group_members).where(models.sso_group_members.c.tenant_id == tenant_id, models.sso_group_members.c.group_id == gid))
    if ids:
        conn.execute(models.sso_group_members.insert(), [{"tenant_id": tenant_id, "group_id": gid, "user_id": u} for u in ids])


def _group_by_id(conn, tenant_id: str, gid: str) -> dict | None:
    r = conn.execute(select(models.sso_groups).where(models.sso_groups.c.tenant_id == tenant_id, models.sso_groups.c.group_id == gid)).first()
    return dict(r._mapping) if r else None


def _clean_group_name(v: Any) -> str:
    if not isinstance(v, str) or not v.strip() or len(v) > 256 or re.search(r"[\x00-\x1f\x7f]", v):
        raise ValueError("displayName must be a non-empty string of at most 256 characters")
    return v.strip()


@scim_router.get("/Groups")
def list_groups(tenant_id: str = Path(pattern=TENANT), t: dict = Depends(scim_auth), filter: str | None = Query(default=None, max_length=300),
                startIndex: int = Query(default=1, ge=1, le=10_000_000), count: int = Query(default=100, ge=0, le=200)) -> JSONResponse:
    q = select(models.sso_groups).where(models.sso_groups.c.tenant_id == tenant_id)
    if filter:
        m = re.fullmatch(r'\s*displayName\s+eq\s+"([^"\\]{1,256})"\s*', filter, re.I)
        if not m:
            return _scim_err(400, "only the filter 'displayName eq \"...\"' is supported", "invalidFilter")
        q = q.where(models.sso_groups.c.display_name == m.group(1))
    with db.get_engine().connect() as c:
        total = c.execute(select(func.count()).select_from(q.subquery())).scalar() or 0
        rows = [dict(r._mapping) for r in c.execute(q.order_by(models.sso_groups.c.created_at, models.sso_groups.c.group_id).offset(startIndex - 1).limit(count))]
        res = [_group_resource(tenant_id, g, _members_of(c, tenant_id, g["group_id"])) for g in rows]
    return _json({"schemas": [SCIM_LIST], "totalResults": total, "startIndex": startIndex, "itemsPerPage": len(res), "Resources": res})


@scim_router.post("/Groups")
async def create_group(request: Request, tenant_id: str = Path(pattern=TENANT), t: dict = Depends(scim_auth)) -> JSONResponse:
    data = await _body(request)
    try:
        name = _clean_group_name(data.get("displayName"))
        with db.get_engine().begin() as c:
            if (c.execute(select(func.count()).select_from(models.sso_groups).where(models.sso_groups.c.tenant_id == tenant_id)).scalar() or 0) >= MAX_GROUPS:
                return _scim_err(409, "group limit reached", "tooMany")
            ids = _member_ids(c, tenant_id, data.get("members", []))
            now = utcnow()
            g = {"tenant_id": tenant_id, "group_id": str(uuid.uuid4()), "display_name": name,
                 "external_id": data["externalId"] if isinstance(data.get("externalId"), str) and len(data["externalId"]) <= 256 else None,
                 "created_at": now, "updated_at": now}
            c.execute(models.sso_groups.insert().values(**g))
            _set_members(c, tenant_id, str(g["group_id"]), ids)
    except ValueError as e:
        return _scim_err(400, str(e), "invalidValue")
    except IntegrityError:
        return _scim_err(409, "displayName already exists", "uniqueness")
    audit(tenant_id, "scim", "scim.group.create", name, {"members": len(ids)})
    return _json(_group_resource(tenant_id, g, ids), 201, Location=f"/v1/tenants/{tenant_id}/scim/v2/Groups/{g['group_id']}")


@scim_router.get("/Groups/{group_id}")
def get_group(group_id: Annotated[str, Path(max_length=64)], tenant_id: str = Path(pattern=TENANT), t: dict = Depends(scim_auth)) -> JSONResponse:
    with db.get_engine().connect() as c:
        g = _group_by_id(c, tenant_id, group_id)
        return _json(_group_resource(tenant_id, g, _members_of(c, tenant_id, group_id))) if g else _scim_err(404, "group not found")


def _write_group(tenant_id: str, gid: str, name: str | None, ext: Any, members: list | None, mode: str, raw_ops: list | None = None) -> JSONResponse:
    """One transaction: apply a name/externalId change and a members change. mode: replace | patch."""
    try:
        with db.get_engine().begin() as c:
            g = _group_by_id(c, tenant_id, gid)
            if not g:
                return _scim_err(404, "group not found")
            before = set(_members_of(c, tenant_id, gid))
            after: set[str] = set(before)
            if mode == "replace":
                after = set(_member_ids(c, tenant_id, members or []))
            else:
                for kind, ids_raw, only in raw_ops or []:
                    if kind == "replace":
                        after = set(_member_ids(c, tenant_id, ids_raw))
                    elif kind == "add":
                        after |= set(_member_ids(c, tenant_id, ids_raw))
                    elif kind == "remove":
                        after = set() if only is None and ids_raw is None else after - ({only} if only else {m["value"] for m in (ids_raw or []) if isinstance(m, dict)})
            if len(after) > MAX_MEMBERS:
                return _scim_err(400, "too many members", "invalidValue")
            _set_members(c, tenant_id, gid, sorted(after))
            values: dict[str, Any] = {"updated_at": utcnow()}
            if name is not None:
                values["display_name"] = name
            if ext != "__keep__":
                values["external_id"] = ext
            c.execute(update(models.sso_groups).where(models.sso_groups.c.tenant_id == tenant_id, models.sso_groups.c.group_id == gid).values(**values))
            fresh = _group_by_id(c, tenant_id, gid)
            members_out = _members_of(c, tenant_id, gid)
    except ValueError as e:
        return _scim_err(400, str(e), "invalidValue")
    except IntegrityError:
        return _scim_err(409, "displayName already exists", "uniqueness")
    if fresh is None:
        return _scim_err(404, "group not found")
    audit(tenant_id, "scim", "scim.group.update", fresh["display_name"], {"added": len(after - before), "removed": len(before - after)})
    return _json(_group_resource(tenant_id, fresh, members_out))


@scim_router.put("/Groups/{group_id}")
async def replace_group(group_id: Annotated[str, Path(max_length=64)], request: Request, tenant_id: str = Path(pattern=TENANT), t: dict = Depends(scim_auth)) -> JSONResponse:
    data = await _body(request)
    try:
        name = _clean_group_name(data.get("displayName"))
    except ValueError as e:
        return _scim_err(400, str(e), "invalidValue")
    ext = data.get("externalId") if isinstance(data.get("externalId"), str) and len(data["externalId"]) <= 256 else None
    return _write_group(tenant_id, group_id, name, ext, data.get("members", []), "replace")


@scim_router.patch("/Groups/{group_id}")
async def patch_group(group_id: Annotated[str, Path(max_length=64)], request: Request, tenant_id: str = Path(pattern=TENANT), t: dict = Depends(scim_auth)) -> JSONResponse:
    data = await _body(request)
    ops = data.get("Operations")
    if not isinstance(ops, list) or not ops or len(ops) > 50:
        return _scim_err(400, "Operations must be a non-empty list (max 50)", "invalidSyntax")
    name: str | None = None
    ext: Any = "__keep__"
    member_ops: list = []
    try:
        for op in ops:
            kind = str(op.get("op", "")).lower() if isinstance(op, dict) else ""
            if kind not in ("add", "replace", "remove"):
                return _scim_err(400, "unsupported operation", "invalidSyntax")
            path, value = op.get("path"), op.get("value")
            path_l = str(path or "").lower()
            if path_l.startswith("members"):
                m = re.fullmatch(r'members\[value\s+eq\s+"([^"\\]{1,64})"\]', str(path), re.I)
                if kind == "remove":
                    member_ops.append(("remove", value if isinstance(value, list) else None, m.group(1) if m else None))
                else:
                    member_ops.append((kind, value, None))
            elif path_l == "displayname" and kind != "remove":
                name = _clean_group_name(value)
            elif path_l == "externalid":
                ext = None if kind == "remove" else (value if isinstance(value, str) and len(value) <= 256 else None)
            elif not path and isinstance(value, dict):       # Okta style: attributes in the value
                if "displayName" in value:
                    name = _clean_group_name(value["displayName"])
                if "members" in value:
                    member_ops.append((kind if kind != "remove" else "replace", value["members"], None))
            # anything else is not stored here and is ignored
    except ValueError as e:
        return _scim_err(400, str(e), "invalidValue")
    return _write_group(tenant_id, group_id, name, ext, None, "patch", member_ops)


@scim_router.delete("/Groups/{group_id}")
def delete_group(group_id: Annotated[str, Path(max_length=64)], tenant_id: str = Path(pattern=TENANT), t: dict = Depends(scim_auth)) -> Response:
    with db.get_engine().begin() as c:
        g = _group_by_id(c, tenant_id, group_id)
        if not g:
            return _scim_err(404, "group not found")
        _set_members(c, tenant_id, group_id, [])
        c.execute(delete(models.sso_groups).where(models.sso_groups.c.tenant_id == tenant_id, models.sso_groups.c.group_id == group_id))
    audit(tenant_id, "scim", "scim.group.delete", g["display_name"])
    return Response(status_code=204, headers={"Cache-Control": "no-store"})
