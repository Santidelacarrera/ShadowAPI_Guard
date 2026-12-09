"""Phase 9: control plane of the SaaS — tenants, agents, tokens, plans/quotas, integrations, audit."""
import csv
import io
import json
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import delete, func, select, update
from typing import Annotated, Any

from .. import db
from ..config import settings
from . import models, notifier, oidc, plans
from .security import (ROLES, TenantCtx, digest, new_secret, platform_admin, policy_key, require, webhook_secret)
from .store import audit, get_tenant, iso, jloads, tenant_settings, utcnow

router = APIRouter(prefix="/v1", tags=["control-plane"])
TENANT_ID = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")]


# ---- platform: tenants -----------------------------------------------------------------------------------------------

class TenantIn(BaseModel):
    id: TENANT_ID
    name: str = Field(min_length=1, max_length=200)
    plan: str = "growth"


@router.post("/admin/tenants", status_code=201)
def create_tenant(t: TenantIn, actor: str = Depends(platform_admin)) -> dict:
    if t.plan not in plans.PLANS:
        raise HTTPException(422, f"unknown plan; choose one of {sorted(plans.PLANS)}")
    token = new_secret("sat_")
    with db.get_engine().begin() as c:
        if c.execute(select(models.tenants.c.id).where(models.tenants.c.id == t.id)).first():
            raise HTTPException(409, "tenant already exists")
        c.execute(models.tenants.insert().values(id=t.id, name=t.name, plan=t.plan, status="active", created_at=utcnow()))
        c.execute(models.api_tokens.insert().values(token_hash=digest(token), tenant_id=t.id, role="admin", label="initial-admin",
                                                    created_at=utcnow()))
    audit(t.id, actor, "tenant.create", t.id, {"plan": t.plan})
    return {"tenant_id": t.id, "plan": t.plan, "admin_token": token, "note": "store the token now: it cannot be shown again"}


@router.get("/admin/tenants")
def list_tenants(actor: str = Depends(platform_admin)) -> list[dict]:
    with db.get_engine().connect() as c:
        rows = c.execute(select(models.tenants).order_by(models.tenants.c.created_at)).fetchall()
        agents = {tid: n for tid, n in c.execute(select(models.agents.c.tenant_id, func.count()).where(
            models.agents.c.status == "active").group_by(models.agents.c.tenant_id)).fetchall()}
    return [{"id": r.id, "name": r.name, "plan": r.plan, "status": r.status, "created_at": iso(r.created_at),
             "active_agents": agents.get(r.id, 0)} for r in rows]


class TenantPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    plan: str | None = None
    status: str | None = Field(default=None, pattern="^(active|suspended)$")


@router.patch("/admin/tenants/{tenant_id}")
def patch_tenant(tenant_id: TENANT_ID, p: TenantPatch, actor: str = Depends(platform_admin)) -> dict:
    values = {k: v for k, v in p.model_dump().items() if v is not None}
    if "plan" in values and values["plan"] not in plans.PLANS:
        raise HTTPException(422, f"unknown plan; choose one of {sorted(plans.PLANS)}")
    if not values:
        raise HTTPException(422, "nothing to change")
    with db.get_engine().begin() as c:
        if not c.execute(update(models.tenants).where(models.tenants.c.id == tenant_id).values(**values)).rowcount:
            raise HTTPException(404, "tenant not found")
    audit(tenant_id, actor, "tenant.update", tenant_id, values)
    return {"tenant_id": tenant_id, **values}


# ---- tenant: agents --------------------------------------------------------------------------------------------------

class AgentIn(BaseModel):
    agent_id: TENANT_ID


def _provision(tenant_id: str, agent_id: str, epoch: int) -> dict:
    key = new_secret("sak_")
    out: dict[str, Any] = {"agent_id": agent_id, "api_key": key, "note": "store these values now: they cannot be shown again",
           "agent_env": {"AGENT_TENANT_ID": tenant_id, "AGENT_ID": agent_id, "AGENT_TRANSPORT": "v1"}}
    try:
        out["policy_key"] = policy_key(tenant_id, agent_id, epoch)
    except HTTPException:
        out["policy_key"] = None
        out["policy_signing"] = "disabled: SAAS_SECRET_KEY is not configured on the server"
    return out


@router.post("/tenants/{tenant_id}/agents", status_code=201)
def enroll_agent(a: AgentIn, ctx: TenantCtx = Depends(require("admin", "agent_admin"))) -> dict:
    plan = plans.get(ctx.plan)
    with db.get_engine().begin() as c:
        n = c.execute(select(func.count()).where(models.agents.c.tenant_id == ctx.tenant_id, models.agents.c.status == "active")).scalar_one()
        if plan.max_agents is not None and n >= plan.max_agents:
            raise HTTPException(402, f"the {plan.name} plan allows {plan.max_agents} agents")
        if c.execute(select(models.agents.c.agent_id).where(models.agents.c.tenant_id == ctx.tenant_id,
                                                            models.agents.c.agent_id == a.agent_id)).first():
            raise HTTPException(409, "agent already exists")
        prov = _provision(ctx.tenant_id, a.agent_id, 1)
        c.execute(models.agents.insert().values(tenant_id=ctx.tenant_id, agent_id=a.agent_id, key_hash=digest(prov["api_key"]),
                                                key_epoch=1, status="active", created_at=utcnow()))
    audit(ctx.tenant_id, ctx.actor, "agent.enroll", a.agent_id)
    return prov


@router.get("/tenants/{tenant_id}/agents")
def list_agents(ctx: TenantCtx = Depends(require("viewer"))) -> list[dict]:
    with db.get_engine().connect() as c:
        rows = c.execute(select(models.agents).where(models.agents.c.tenant_id == ctx.tenant_id).order_by(models.agents.c.agent_id)).fetchall()
    now = utcnow()
    from .store import as_utc
    return [{"agent_id": r.agent_id, "status": r.status, "created_at": iso(r.created_at), "last_seen": iso(r.last_seen),
             "agent_version": r.agent_version, "mode": r.mode,
             "online": bool(r.last_seen and now - as_utc(r.last_seen) < timedelta(minutes=5))} for r in rows]


@router.post("/tenants/{tenant_id}/agents/{agent_id}/rotate")
def rotate_agent(agent_id: TENANT_ID, ctx: TenantCtx = Depends(require("admin", "agent_admin"))) -> dict:
    with db.get_engine().begin() as c:
        r = c.execute(select(models.agents).where(models.agents.c.tenant_id == ctx.tenant_id, models.agents.c.agent_id == agent_id)).first()
        if not r or r.status != "active":
            raise HTTPException(404, "agent not found")
        prov = _provision(ctx.tenant_id, agent_id, r.key_epoch + 1)
        c.execute(update(models.agents).where(models.agents.c.tenant_id == ctx.tenant_id, models.agents.c.agent_id == agent_id)
                  .values(key_hash=digest(prov["api_key"]), key_epoch=r.key_epoch + 1))
    audit(ctx.tenant_id, ctx.actor, "agent.rotate", agent_id)
    return prov


@router.delete("/tenants/{tenant_id}/agents/{agent_id}")
def revoke_agent(agent_id: TENANT_ID, ctx: TenantCtx = Depends(require("admin", "agent_admin"))) -> dict:
    with db.get_engine().begin() as c:
        n = c.execute(update(models.agents).where(models.agents.c.tenant_id == ctx.tenant_id, models.agents.c.agent_id == agent_id)
                      .values(status="revoked")).rowcount
    if not n:
        raise HTTPException(404, "agent not found")
    audit(ctx.tenant_id, ctx.actor, "agent.revoke", agent_id)
    return {"agent_id": agent_id, "status": "revoked"}


# ---- tenant: API tokens ----------------------------------------------------------------------------------------------

class TokenIn(BaseModel):
    role: str
    label: str = Field(default="", max_length=128)


@router.post("/tenants/{tenant_id}/tokens", status_code=201)
def create_token(t: TokenIn, ctx: TenantCtx = Depends(require("admin"))) -> dict:
    if t.role not in ROLES:
        raise HTTPException(422, f"role must be one of {sorted(ROLES)}")
    token = new_secret("sat_")
    with db.get_engine().begin() as c:
        c.execute(models.api_tokens.insert().values(token_hash=digest(token), tenant_id=ctx.tenant_id, role=t.role, label=t.label,
                                                    created_at=utcnow()))
    audit(ctx.tenant_id, ctx.actor, "token.create", digest(token)[:12], {"role": t.role, "label": t.label})
    return {"id": digest(token)[:12], "role": t.role, "token": token, "note": "store the token now: it cannot be shown again"}


@router.get("/tenants/{tenant_id}/tokens")
def list_tokens(ctx: TenantCtx = Depends(require("admin"))) -> list[dict]:
    with db.get_engine().connect() as c:
        rows = c.execute(select(models.api_tokens).where(models.api_tokens.c.tenant_id == ctx.tenant_id)
                         .order_by(models.api_tokens.c.created_at)).fetchall()
    return [{"id": r.token_hash[:12], "role": r.role, "label": r.label, "created_at": iso(r.created_at),
             "revoked": r.revoked_at is not None} for r in rows]


@router.delete("/tenants/{tenant_id}/tokens/{token_id}")
def revoke_token(token_id: str, ctx: TenantCtx = Depends(require("admin"))) -> dict:
    if len(token_id) != 12:
        raise HTTPException(422, "invalid token id")
    with db.get_engine().begin() as c:
        n = c.execute(update(models.api_tokens).where(models.api_tokens.c.tenant_id == ctx.tenant_id,
                                                      models.api_tokens.c.token_hash.like(token_id + "%"),
                                                      models.api_tokens.c.revoked_at.is_(None)).values(revoked_at=utcnow())).rowcount
    if not n:
        raise HTTPException(404, "token not found")
    audit(ctx.tenant_id, ctx.actor, "token.revoke", token_id)
    return {"id": token_id, "revoked": True}


@router.get("/tenants/{tenant_id}/me")
def whoami(ctx: TenantCtx = Depends(require("viewer", allow_ci=True))) -> dict:
    """Who am I here: lets a UI show/hide actions. Authorisation is still enforced by every endpoint."""
    return {"tenant_id": ctx.tenant_id, "role": ctx.role, "plan": ctx.plan, "features": sorted(plans.get(ctx.plan).features),
            "platform_operator": ctx.platform}


# ---- tenant: settings, integrations, usage, audit --------------------------------------------------------------------

class SettingsIn(BaseModel):
    store_body_samples: bool | None = None
    event_retention_days: int | None = Field(default=None, ge=1, le=3650)
    bola_ignore_principals: list[Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]] | None = Field(default=None, max_length=500)


@router.get("/tenants/{tenant_id}/settings")
def get_settings(ctx: TenantCtx = Depends(require("viewer"))) -> dict:
    t = get_tenant(ctx.tenant_id) or {}
    s = tenant_settings(t)
    for k in ("oidc", "saml", "scim"):
        s.pop(k, None)        # IdP group names and the SCIM token digest are not for every viewer; admins read them from /integrations/*
    return {**s, "plan": t.get("plan"), "slack_configured": bool(t.get("slack_webhook_url"))}


@router.put("/tenants/{tenant_id}/settings")
def put_settings(s: SettingsIn, ctx: TenantCtx = Depends(require("admin"))) -> dict:
    t = get_tenant(ctx.tenant_id) or {}
    cur = jloads(t.get("settings"), {})
    cur.update({k: v for k, v in s.model_dump().items() if v is not None})
    with db.get_engine().begin() as c:
        c.execute(update(models.tenants).where(models.tenants.c.id == ctx.tenant_id).values(settings=json.dumps(cur, sort_keys=True)))
    audit(ctx.tenant_id, ctx.actor, "settings.update", "", {k: v for k, v in cur.items() if k != "bola_ignore_principals"})
    return tenant_settings({"settings": json.dumps(cur)})


class SlackIn(BaseModel):
    url: str = Field(max_length=500)


@router.put("/tenants/{tenant_id}/integrations/slack")
def put_slack(s: SlackIn, ctx: TenantCtx = Depends(require("admin", "slack"))) -> dict:
    if not notifier.valid_slack_url(s.url):
        raise HTTPException(422, "only https://hooks.slack.com/... webhook URLs are accepted")
    with db.get_engine().begin() as c:
        c.execute(update(models.tenants).where(models.tenants.c.id == ctx.tenant_id).values(slack_webhook_url=s.url))
    audit(ctx.tenant_id, ctx.actor, "integration.slack.set")
    return {"slack_configured": True}


@router.delete("/tenants/{tenant_id}/integrations/slack")
def delete_slack(ctx: TenantCtx = Depends(require("admin", "slack"))) -> dict:
    with db.get_engine().begin() as c:
        c.execute(update(models.tenants).where(models.tenants.c.id == ctx.tenant_id).values(slack_webhook_url=None))
    audit(ctx.tenant_id, ctx.actor, "integration.slack.remove")
    return {"slack_configured": False}


# ---- SSO (OpenID Connect) ----------------------------------------------------------------------------------------------

class OIDCIn(BaseModel):
    issuer: str = Field(max_length=300)
    audience: str = Field(max_length=256, description="the OIDC client id of the dashboard application")
    jwks_url: str = Field(max_length=300)
    role_claim: str = Field(default="groups", max_length=64)
    role_map: dict[str, str] = Field(description="IdP group -> viewer | analyst | admin")
    default_role: str | None = None
    enabled: bool = True


@router.put("/tenants/{tenant_id}/integrations/oidc")
def put_oidc(o: OIDCIn, ctx: TenantCtx = Depends(require("admin", "sso"))) -> dict:
    try:
        cfg = oidc.validate_config(o.model_dump(), settings.oidc_allow_insecure_loopback)
    except oidc.OIDCConfigError as e:
        raise HTTPException(422, str(e)) from None
    t = get_tenant(ctx.tenant_id) or {}
    cur = jloads(t.get("settings"), {})
    cur["oidc"] = cfg
    with db.get_engine().begin() as c:
        c.execute(update(models.tenants).where(models.tenants.c.id == ctx.tenant_id).values(settings=json.dumps(cur, sort_keys=True)))
    oidc.reset_cache()
    audit(ctx.tenant_id, ctx.actor, "integration.oidc.set", cfg["issuer"], {"audience": cfg["audience"], "groups": sorted(cfg["role_map"])})
    return cfg


@router.get("/tenants/{tenant_id}/integrations/oidc")
def get_oidc(ctx: TenantCtx = Depends(require("admin", "sso"))) -> dict:
    t = get_tenant(ctx.tenant_id) or {}
    return jloads(t.get("settings"), {}).get("oidc") or {"enabled": False}


@router.delete("/tenants/{tenant_id}/integrations/oidc")
def delete_oidc(ctx: TenantCtx = Depends(require("admin", "sso"))) -> dict:
    t = get_tenant(ctx.tenant_id) or {}
    cur = jloads(t.get("settings"), {})
    cur.pop("oidc", None)
    with db.get_engine().begin() as c:
        c.execute(update(models.tenants).where(models.tenants.c.id == ctx.tenant_id).values(settings=json.dumps(cur, sort_keys=True)))
    audit(ctx.tenant_id, ctx.actor, "integration.oidc.remove")
    return {"enabled": False}


auth_router = APIRouter(prefix="/v1/auth", tags=["auth"])


@auth_router.get("/oidc/config")
def oidc_public_config(tenant: Annotated[str, Query(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")]) -> dict:
    """What the browser needs to start the PKCE flow for a tenant. Unknown, suspended and unconfigured tenants answer alike."""
    t = get_tenant(tenant)
    cfg = oidc.public_config(jloads(t.get("settings"), {}).get("oidc")) if t and t["status"] == "active" and plans.has_feature(t["plan"], "sso") else None
    if not cfg:
        raise HTTPException(404, "single sign-on is not configured")
    return cfg


@router.get("/tenants/{tenant_id}/usage")
def get_usage(ctx: TenantCtx = Depends(require("viewer"))) -> dict:
    plan = plans.get(ctx.plan)
    period = utcnow().strftime("%Y-%m")
    with db.get_engine().connect() as c:
        used = c.execute(select(models.usage.c.events).where(models.usage.c.tenant_id == ctx.tenant_id,
                                                              models.usage.c.period == period)).scalar() or 0
        history = c.execute(select(models.usage).where(models.usage.c.tenant_id == ctx.tenant_id)
                            .order_by(models.usage.c.period.desc()).limit(12)).fetchall()
    return {"plan": plan.name, "price_usd": plan.price_usd, "period": period, "events": used, "limit": plan.monthly_events,
            "remaining": None if plan.monthly_events is None else max(plan.monthly_events - used, 0),
            "utilisation": None if plan.monthly_events is None else round(used / plan.monthly_events, 4),
            "features": sorted(plan.features), "history": [{"period": h.period, "events": h.events} for h in history]}


@router.get("/tenants/{tenant_id}/audit")
def get_audit(limit: int = Query(100, ge=1, le=1000), offset: int = Query(0, ge=0), format: str = Query("json", pattern="^(json|csv)$"),
              ctx: TenantCtx = Depends(require("admin"))):
    with db.get_engine().connect() as c:
        rows = c.execute(select(models.audit_log).where(models.audit_log.c.tenant_id == ctx.tenant_id)
                         .order_by(models.audit_log.c.id.desc()).limit(limit).offset(offset)).fetchall()
    items = [{"id": r.id, "ts": iso(r.ts), "actor": r.actor, "action": r.action, "target": r.target, "detail": jloads(r.detail, {})} for r in rows]
    if format == "csv":
        if not plans.has_feature(ctx.plan, "audit_export"):
            raise HTTPException(402, "feature 'audit_export' is not included in the plan")
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "ts", "actor", "action", "target", "detail"])
        for i in items:
            w.writerow([i["id"], i["ts"], _csv_safe(i["actor"]), i["action"], _csv_safe(i["target"]), _csv_safe(json.dumps(i["detail"]))])
        return PlainTextResponse(buf.getvalue(), media_type="text/csv")
    return items


def _csv_safe(v: str) -> str:
    """Neutralise spreadsheet formula injection in exported cells."""
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v


@router.get("/tenants/{tenant_id}/ci/webhook-secret")
def get_webhook_secret(ctx: TenantCtx = Depends(require("admin", "ci_integration"))) -> dict:
    t = get_tenant(ctx.tenant_id) or {}
    return {"secret": webhook_secret(ctx.tenant_id, t["webhook_epoch"]), "epoch": t["webhook_epoch"],
            "github": "X-Hub-Signature-256: sha256=HMAC_SHA256(secret, raw body)", "gitlab": "X-Gitlab-Token: <secret>"}


@router.post("/tenants/{tenant_id}/ci/webhook-secret/rotate")
def rotate_webhook_secret(ctx: TenantCtx = Depends(require("admin", "ci_integration"))) -> dict:
    with db.get_engine().begin() as c:
        c.execute(update(models.tenants).where(models.tenants.c.id == ctx.tenant_id)
                  .values(webhook_epoch=models.tenants.c.webhook_epoch + 1))
    audit(ctx.tenant_id, ctx.actor, "ci.webhook_secret.rotate")
    return get_webhook_secret(ctx)


# ---- data subject erasure (Phase 7) ----------------------------------------------------------------------------------

@router.delete("/tenants/{tenant_id}/principals/{principal_ref}")
def erase_principal(principal_ref: str, ctx: TenantCtx = Depends(require("admin"))) -> dict:
    """Delete everything stored for one pseudonymous principal (right to erasure). The caller who holds the
    pseudonymisation key can compute the reference of a known person; the platform never needs the identity."""
    if len(principal_ref) != 32 or any(ch not in "0123456789abcdef" for ch in principal_ref):
        raise HTTPException(422, "principal_ref must be a 128-bit lowercase hex reference")
    with db.get_engine().begin() as c:
        ev = c.execute(delete(models.events).where(models.events.c.tenant_id == ctx.tenant_id,
                                                   models.events.c.principal_ref == principal_ref)).rowcount
        po = c.execute(delete(models.principal_objects).where(models.principal_objects.c.tenant_id == ctx.tenant_id,
                                                              models.principal_objects.c.principal_ref == principal_ref)).rowcount
        inc = c.execute(delete(models.incidents).where(models.incidents.c.tenant_id == ctx.tenant_id,
                                                       models.incidents.c.principal_ref == principal_ref)).rowcount
    audit(ctx.tenant_id, ctx.actor, "privacy.erase_principal", principal_ref[:8] + "…", {"events": ev, "graph_rows": po, "incidents": inc})
    return {"principal_ref": principal_ref, "deleted": {"events": ev, "access_graph_rows": po, "incidents": inc}}
