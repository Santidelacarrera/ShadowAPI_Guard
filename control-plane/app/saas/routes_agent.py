"""Agent-facing endpoints: batch ingestion and policy synchronisation."""
import logging
import time

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, ValidationError

from .. import metrics
from ..config import settings
from . import ingest_v1, policies
from .contract_v1 import BatchEnvelope
from .security import AgentCtx, agent_auth
from .store import get_tenant

log = logging.getLogger("saas.agent")
router = APIRouter(prefix="/v1", tags=["agent"])


async def _read_limited(request: Request, limit: int) -> bytes:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > limit:
        raise HTTPException(413, "request body too large")
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > limit:       # chunked uploads have no Content-Length: enforce while reading
            raise HTTPException(413, "request body too large")
    return bytes(buf)


@router.post("/events", status_code=202)
async def ingest(request: Request, agent: AgentCtx = Depends(agent_auth),
                 x_shadowapi_tenant: str = Header(default=""), x_shadowapi_agent: str = Header(default=""),
                 x_shadowapi_schema: str = Header(default=""), x_shadowapi_timestamp: str = Header(default=""),
                 idempotency_key: str = Header(default=""), user_agent: str = Header(default="")):
    # the declared scope must equal the credential's scope (defence in depth: the credential decides)
    if (x_shadowapi_tenant and x_shadowapi_tenant != agent.tenant_id) or (x_shadowapi_agent and x_shadowapi_agent != agent.agent_id):
        metrics.inc("shadowapi_v1_scope_violations_total")
        raise HTTPException(403, "declared tenant/agent do not match the credential")
    # replay bound: a captured request is useless outside the skew window
    if x_shadowapi_timestamp:
        try:
            skew = abs(time.time() - int(x_shadowapi_timestamp))
        except ValueError:
            raise HTTPException(400, "invalid X-ShadowAPI-Timestamp") from None
        if skew > settings.agent_ts_window:
            raise HTTPException(401, "request timestamp outside the accepted window")
    if not ingest_v1.rate_allow(f"{agent.tenant_id}/{agent.agent_id}"):
        raise HTTPException(429, "agent rate limit exceeded", headers={"Retry-After": "1"})
    body = await _read_limited(request, settings.v1_max_body_bytes)
    try:
        env = BatchEnvelope.model_validate_json(body)
    except ValidationError as e:
        err = e.errors()[0]
        raise HTTPException(422, f"invalid batch: {'.'.join(str(p) for p in err['loc'])}: {err['type']}") from None
    if idempotency_key and idempotency_key != env.batch_id:
        raise HTTPException(400, "Idempotency-Key must equal batch_id")
    tenant = get_tenant(agent.tenant_id)
    if tenant is None:
        raise HTTPException(401, "invalid agent credential")
    try:
        result = ingest_v1.process(agent, env, tenant, user_agent)
    except ingest_v1.IngestError as e:
        return JSONResponse({"error": e.code, "message": e.message}, status_code=e.status, headers=e.headers)
    return JSONResponse(result, status_code=200 if result["duplicate"] else 202)


@router.get("/agent/policies", tags=["policies"])
def agent_policies(agent: AgentCtx = Depends(agent_auth)) -> dict:
    return policies.envelope_for_agent(agent.tenant_id, agent.agent_id, agent.key_epoch)


class Ack(BaseModel):
    policy_id: str = Field(pattern=r"^[0-9a-f-]{36}$")
    version: int = Field(ge=1)
    state: str
    enforced: bool = False
    detail: str = Field(default="", max_length=300)


@router.post("/agent/policies/ack", tags=["policies"])
def agent_ack(ack: Ack, agent: AgentCtx = Depends(agent_auth)) -> dict:
    try:
        policies.record_ack(agent.tenant_id, agent.agent_id, ack.policy_id, ack.version, ack.state, ack.enforced, ack.detail)
    except LookupError:
        raise HTTPException(404, "unknown policy") from None
    except policies.PolicyError as e:
        raise HTTPException(422, str(e)) from None
    return {"ok": True}

