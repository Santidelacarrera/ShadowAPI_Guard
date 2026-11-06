"""Tenant-facing analysis endpoints: inventory, OpenAPI reconstruction, BOLA incidents, contracts and drift,
data protection, policies, overview and reports. Authorisation is by `require(role, feature)`."""
import hashlib
import hmac
import json
import logging
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Header, HTTPException, Path, Query, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, StringConstraints
from sqlalchemy import select

from .. import db
from ..config import settings
from . import classify, drift, inventory, models, notifier, plans, policies, views
from .security import TenantCtx, require, webhook_secret
from .store import audit, get_tenant, iso, jloads

log = logging.getLogger("saas.tenant")
router = APIRouter(prefix="/v1/tenants/{tenant_id}", tags=["tenant"])
TENANT_PATH = Path(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
Route = Annotated[str, StringConstraints(min_length=1, max_length=512, pattern=r"^/[^?#\s]*$")]


# ---- overview / events -----------------------------------------------------------------------------------------------

@router.get("/overview")
def overview(ctx: TenantCtx = Depends(require("viewer", "dashboard"))) -> dict:
    ov = views.overview(ctx.tenant_id, ctx.plan)
    ov["posture"] = views.posture(ov)
    return ov


@router.get("/events")
def events(principal_ref: str | None = Query(default=None, pattern=r"^[0-9a-f]{32}$"), route: str | None = Query(default=None, max_length=512),
           limit: int = Query(50, ge=1, le=500), ctx: TenantCtx = Depends(require("analyst"))) -> dict:
    q = select(models.events).where(models.events.c.tenant_id == ctx.tenant_id)
    if principal_ref:
        q = q.where(models.events.c.principal_ref == principal_ref)
    if route:
        q = q.where(models.events.c.route == route)
    with db.get_engine().connect() as c:
        rows = c.execute(q.order_by(models.events.c.observed_at.desc()).limit(limit)).fetchall()
    return {"items": [{"event_id": r.event_id, "observed_at": iso(r.observed_at), "agent_id": r.agent_id, "service": r.service,
                       "method": r.method, "route": r.route, "status": r.status, "principal_ref": r.principal_ref,
                       "event": jloads(r.payload, {})} for r in rows]}


# ---- discovery + OpenAPI reconstruction ------------------------------------------------------------------------------

@router.get("/inventory")
def get_inventory(service: str | None = Query(default=None, max_length=128),
                  classification: str | None = Query(default=None, pattern="^(shadow|documented|accepted|undocumented)$"),
                  include_noise: bool = False, ctx: TenantCtx = Depends(require("viewer", "inventory"))) -> dict:
    return inventory.list_items(ctx.tenant_id, service, classification, include_noise)


class AcceptIn(BaseModel):
    method: str = Field(default="*", pattern=r"^(\*|[A-Z]{3,10})$")
    route: Route
    reason: str = Field(default="", max_length=300)


@router.post("/inventory/accepted", status_code=201)
def accept_endpoint(a: AcceptIn, ctx: TenantCtx = Depends(require("analyst", "inventory"))) -> dict:
    inventory.accept(ctx.tenant_id, a.method, a.route, a.reason)
    audit(ctx.tenant_id, ctx.actor, "inventory.accept", f"{a.method} {a.route}", {"reason": a.reason})
    return {"accepted": True, **a.model_dump()}


@router.get("/openapi")
def get_openapi(scope: str = Query("shadow", pattern="^(shadow|all)$"), service: str | None = Query(default=None, max_length=128),
                ctx: TenantCtx = Depends(require("viewer", "openapi_reconstruction"))) -> dict:
    return inventory.build_openapi(ctx.tenant_id, scope, service)


# ---- BOLA / IDOR -----------------------------------------------------------------------------------------------------

@router.get("/incidents")
def incidents(level: str | None = Query(default=None, pattern="^(indication|evidence|confirmed)$"),
              status: str | None = Query(default=None, pattern="^(open|dismissed|confirmed)$"),
              limit: int = Query(100, ge=1, le=500), ctx: TenantCtx = Depends(require("viewer", "bola_engine"))) -> dict:
    return views.list_incidents(ctx.tenant_id, level, status, limit)


@router.get("/incidents/{incident_id}")
def incident(incident_id: int, ctx: TenantCtx = Depends(require("viewer", "bola_engine"))) -> dict:
    d = views.incident_detail(ctx.tenant_id, incident_id)
    if not d:
        raise HTTPException(404, "incident not found")
    return d


class DecisionIn(BaseModel):
    decision: str = Field(pattern="^(confirm|dismiss|reopen)$")


@router.post("/incidents/{incident_id}/decision")
def decide(incident_id: int, d: DecisionIn, ctx: TenantCtx = Depends(require("analyst", "bola_engine"))) -> dict:
    if not views.decide_incident(ctx.tenant_id, incident_id, d.decision, ctx.actor):
        raise HTTPException(404, "incident not found")
    audit(ctx.tenant_id, ctx.actor, f"incident.{d.decision}", str(incident_id))
    return {"id": incident_id, "decision": d.decision}


class MitigationIn(BaseModel):
    kind: str = Field(default="rate_limit", pattern="^(rate_limit|block_principal|block_route)$")
    mode: str = Field(default="monitor", pattern="^(monitor|enforce)$")
    limit_per_minute: int = Field(default=10, ge=1, le=100000)
    ttl_hours: float = Field(default=24, gt=0, le=720)


@router.post("/incidents/{incident_id}/mitigation", status_code=201)
def mitigate(incident_id: int, m: MitigationIn, ctx: TenantCtx = Depends(require("admin", "mitigation"))) -> dict:
    with db.get_engine().connect() as c:
        r = c.execute(select(models.incidents).where(models.incidents.c.tenant_id == ctx.tenant_id, models.incidents.c.id == incident_id)).first()
    if not r:
        raise HTTPException(404, "incident not found")
    if r.principal_ref == "unattributed" and m.kind != "block_route":
        raise HTTPException(422, "an unattributed incident has no principal to mitigate; use block_route")
    try:
        return policies.mitigate_incident(ctx.tenant_id, ctx.actor, dict(r._mapping), m.kind, m.mode, m.limit_per_minute, m.ttl_hours)
    except policies.PolicyError as e:
        raise HTTPException(422, str(e)) from None


# ---- contracts + Specification Drift ---------------------------------------------------------------------------------

class ContractIn(BaseModel):
    service: Annotated[str, StringConstraints(pattern=r"^(\*|[A-Za-z0-9][A-Za-z0-9._:-]{0,127})$")]
    version: str = Field(default="unversioned", max_length=64)
    source_ref: str = Field(default="", max_length=256)     # commit sha / pipeline URL
    spec: Any                                                 # the OpenAPI document (object, or its JSON/YAML text)


def _store_contract(ctx_tenant: str, actor: str, c: ContractIn) -> dict:
    raw = c.spec if isinstance(c.spec, str) else json.dumps(c.spec)
    try:
        res = drift.register_contract(ctx_tenant, c.service, c.version, c.source_ref, raw.encode(), actor)
    except drift.ContractError as e:
        raise HTTPException(422, str(e)) from None
    audit(ctx_tenant, actor, "contract.register", f"{c.service}@{c.version}", {"source_ref": c.source_ref, "duplicate": res["duplicate"]})
    return res


@router.post("/contracts", status_code=201)
def post_contract(c: ContractIn, ctx: TenantCtx = Depends(require("admin", "ci_integration", allow_ci=True))) -> dict:
    return _store_contract(ctx.tenant_id, ctx.actor, c)


@router.post("/contracts/webhook", status_code=201)
async def contract_webhook(request: Request, tenant_id: str = TENANT_PATH, x_hub_signature_256: str = Header(default=""),
                           x_gitlab_token: str = Header(default="")) -> dict:
    """CI webhook for GitHub Actions / GitLab CI: authenticated by a per-tenant secret (HMAC of the raw body for
    GitHub style, shared token for GitLab style), not by a user token. Same payload as POST /contracts."""
    tenant = get_tenant(tenant_id)
    if tenant is None or tenant["status"] != "active" or not plans.has_feature(tenant["plan"], "ci_integration"):
        raise HTTPException(403, "webhook not available")      # same answer for unknown tenant and ineligible plan
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > 5 * 1024 * 1024:
        raise HTTPException(413, "payload too large")
    body = await request.body()
    if len(body) > 5 * 1024 * 1024:
        raise HTTPException(413, "payload too large")
    secret = webhook_secret(tenant_id, tenant["webhook_epoch"])
    ok = False
    if x_hub_signature_256.startswith("sha256="):
        want = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        ok = hmac.compare_digest(want, x_hub_signature_256[7:])
    elif x_gitlab_token:
        ok = hmac.compare_digest(x_gitlab_token, secret)
    if not ok:
        audit(tenant_id, "webhook", "contract.webhook.rejected", "", {})
        raise HTTPException(401, "invalid webhook signature")
    try:
        c = ContractIn.model_validate_json(body)
    except ValueError:
        raise HTTPException(422, "invalid payload") from None
    return _store_contract(tenant_id, "ci-webhook", c)


@router.get("/contracts")
def get_contracts(ctx: TenantCtx = Depends(require("viewer", "spec_drift"))) -> list[dict]:
    return drift.list_contracts(ctx.tenant_id)


@router.get("/drift")
def get_drift(status: str | None = Query("open", pattern="^(open|resolved|accepted)$"),
              severity: str | None = Query(default=None, pattern="^(low|medium|high|critical)$"),
              kind: str | None = Query(default=None, max_length=40), limit: int = Query(200, ge=1, le=1000), offset: int = Query(0, ge=0),
              ctx: TenantCtx = Depends(require("viewer", "spec_drift"))) -> dict:
    return drift.list_findings(ctx.tenant_id, status, severity, kind, limit, offset)


@router.get("/drift/{finding_id}/diff")
def get_diff(finding_id: int, ctx: TenantCtx = Depends(require("viewer", "spec_drift"))) -> dict:
    d = drift.diff_view(ctx.tenant_id, finding_id)
    if not d:
        raise HTTPException(404, "finding not found")
    return d


class FindingStatus(BaseModel):
    status: str = Field(pattern="^(open|resolved|accepted)$")


@router.post("/drift/{finding_id}/status")
def set_finding_status(finding_id: int, s: FindingStatus, ctx: TenantCtx = Depends(require("analyst", "spec_drift"))) -> dict:
    if not drift.resolve_finding(ctx.tenant_id, finding_id, s.status):
        raise HTTPException(404, "finding not found")
    audit(ctx.tenant_id, ctx.actor, "drift.status", str(finding_id), {"status": s.status})
    return {"id": finding_id, "status": s.status}


@router.post("/drift/evaluate")
def evaluate_drift(ctx: TenantCtx = Depends(require("analyst", "spec_drift"))) -> dict:
    with db.get_engine().begin() as c:
        created = drift.evaluate(c, ctx.tenant_id, full=True)
    return {"new_findings": len(created)}


# ---- data protection -------------------------------------------------------------------------------------------------

@router.get("/data-protection/classification")
def classification(route: str | None = Query(default=None, max_length=512), ctx: TenantCtx = Depends(require("viewer", "data_classification"))) -> dict:
    return classify.report(ctx.tenant_id, route)


class MaskingIn(BaseModel):
    route: Route
    method: str = Field(default="*", pattern=r"^(\*|[A-Z]{3,10})$")
    mode: str = Field(default="monitor", pattern="^(monitor|enforce)$")


@router.post("/data-protection/masking-proposal", status_code=201)
def masking_proposal(m: MaskingIn, ctx: TenantCtx = Depends(require("admin", "advanced_policies"))) -> dict:
    """Draft a mask_field policy covering every sensitive response field observed on a route. Never auto-published."""
    rep = classify.report(ctx.tenant_id, m.route)
    fields = sorted({f["field"] for e in rep["endpoints"] for f in e["fields"] if f["direction"] == "response"})
    if not fields:
        raise HTTPException(404, "no sensitive response fields observed on this route")
    try:
        return policies.create(ctx.tenant_id, ctx.actor, "mask_field", m.mode, {"method": m.method, "route": m.route, "direction": "response",
                                                                                 "fields": fields[:50]}, reason="masking proposal from classification")
    except policies.PolicyError as e:
        raise HTTPException(422, str(e)) from None


# ---- policies --------------------------------------------------------------------------------------------------------

class PolicyIn(BaseModel):
    kind: str
    mode: str = Field(default="monitor", pattern="^(monitor|enforce)$")
    spec: dict
    targets: list[str] = Field(default_factory=lambda: ["*"], max_length=100)
    ttl_hours: float = Field(default=24, gt=0, le=720)
    reason: str = Field(default="", max_length=500)


def _pol(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except policies.PolicyError as e:
        raise HTTPException(422, str(e)) from None
    except LookupError as e:
        raise HTTPException(404, str(e)) from None


@router.get("/policies")
def list_policies(status: str | None = Query(default=None, pattern="^(draft|published|revoked)$"),
                  ctx: TenantCtx = Depends(require("viewer", "advanced_policies"))) -> list[dict]:
    return policies.list_policies(ctx.tenant_id, status)


@router.post("/policies", status_code=201)
def create_policy(p: PolicyIn, ctx: TenantCtx = Depends(require("admin", "advanced_policies"))) -> dict:
    return _pol(policies.create, ctx.tenant_id, ctx.actor, p.kind, p.mode, p.spec, p.targets, p.ttl_hours, p.reason)


class VersionIn(BaseModel):
    spec: dict | None = None
    mode: str | None = Field(default=None, pattern="^(monitor|enforce)$")
    ttl_hours: float | None = Field(default=None, gt=0, le=720)
    reason: str = Field(default="", max_length=500)


@router.post("/policies/{policy_id}/versions", status_code=201)
def policy_version(policy_id: str, v: VersionIn, ctx: TenantCtx = Depends(require("admin", "advanced_policies"))) -> dict:
    return _pol(policies.new_version, ctx.tenant_id, ctx.actor, policy_id, v.spec, v.mode, v.ttl_hours, v.reason)


@router.post("/policies/{policy_id}/publish")
def publish_policy(policy_id: str, version: int | None = None, ctx: TenantCtx = Depends(require("admin", "advanced_policies"))) -> dict:
    return _pol(policies.publish, ctx.tenant_id, ctx.actor, policy_id, version)


class RevokeIn(BaseModel):
    reason: str = Field(default="", max_length=500)


@router.post("/policies/{policy_id}/revoke")
def revoke_policy(policy_id: str, r: RevokeIn, ctx: TenantCtx = Depends(require("admin", "advanced_policies"))) -> dict:
    if not policies.revoke(ctx.tenant_id, ctx.actor, policy_id, r.reason):
        raise HTTPException(404, "no active policy with that id")
    return {"policy_id": policy_id, "status": "revoked"}


class RollbackIn(BaseModel):
    to_version: int = Field(ge=1)


@router.post("/policies/{policy_id}/rollback")
def rollback_policy(policy_id: str, r: RollbackIn, ctx: TenantCtx = Depends(require("admin", "advanced_policies"))) -> dict:
    return _pol(policies.rollback, ctx.tenant_id, ctx.actor, policy_id, r.to_version)


# ---- reports ---------------------------------------------------------------------------------------------------------

@router.get("/reports/security")
def security_report(format: str = Query("json", pattern="^(json|md)$"), ctx: TenantCtx = Depends(require("viewer", "reports"))):
    rep = views.security_report(ctx.tenant_id, ctx.plan)
    return PlainTextResponse(views.report_markdown(rep), media_type="text/markdown") if format == "md" else rep


_ = (settings, notifier)
