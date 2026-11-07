"""Enterprise identity: SAML 2.0 login, SCIM 2.0 provisioning, and the admin endpoints that configure them."""
import json
import logging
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
from .security import TenantCtx, require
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
    role = saml.map_role(cfg, a.groups)
    if role is None:
        raise _deny(tenant_id, "no_mapped_group", 403)
    allowed, user_id = directory.admit(tenant, a.name_id, a.email)
    if not allowed:
        raise _deny(tenant_id, "not_provisioned", 403)
    hours = min(max(settings.sso_session_hours, 1), 24 * 7)
    token, expires = directory.issue_session(tenant_id, user_id, role, f"saml:{(a.email or a.name_id)[:120]}", timedelta(hours=hours), a.session_not_on_or_after)
    audit(tenant_id, f"saml:{(a.email or a.name_id)[:120]}", "sso.saml.login", "", {"role": role})
    frag = urlencode({"sso_token": token, "tenant": tenant_id, "expires": iso(expires)}, quote_via=quote)
    return RedirectResponse(f'{cfg["return_url"]}#{frag}', status_code=303, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


@auth_router.post("/logout")
def logout(authorization: str = Header(default="")) -> dict:
    scheme, _, tok = authorization.partition(" ")
    if scheme.lower() == "bearer" and tok.startswith("sas_"):
        directory.revoke_session(tok.strip())
    return {"ok": True}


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
            "base_url": f"/v1/tenants/{ctx.tenant_id}/scim/v2"}


@admin_router.post("/tenants/{tenant_id}/integrations/scim/token")
def rotate_scim_token(ctx: TenantCtx = Depends(require("admin", "sso"))) -> dict:
    """Enable SCIM (or rotate its bearer token). While enabled, SSO logins require a provisioned, active user."""
    token, h = directory.new_scim_token()
    _save_settings(ctx.tenant_id, lambda cur: cur.__setitem__("scim", {"enabled": True, "token_hash": h, "token_created_at": iso(utcnow())}))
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
    assert t is not None  # noqa: S101 (narrowing for the type checker; `ok` already implies it)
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
    return _json({"schemas": [SCIM_LIST], "totalResults": 1, "Resources": [{"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "User", "name": "User",
                                                                              "endpoint": "/Users", "schema": SCIM_USER}]})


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
        c.execute(delete(models.sso_users).where(models.sso_users.c.tenant_id == tenant_id, models.sso_users.c.user_id == user_id))
    audit(tenant_id, "scim", "scim.user.delete", u["user_name"], {"sessions_revoked": revoked})
    return Response(status_code=204, headers={"Cache-Control": "no-store"})
