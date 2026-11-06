"""Phase 2: ingestion of agent batches (contract v1).

One request = one database transaction: events, inventory, schemas, classification, access graph,
incidents, drift and usage all commit together or not at all. That makes retries safe:
  * a batch id already seen is acknowledged without being processed again;
  * events are keyed by (tenant, event_id) and derived data is computed only for events that were
    newly inserted, so replaying a batch (or part of it) cannot double-count anything.
"""
import json
import threading
import time
from datetime import timedelta

from pydantic import ValidationError
from sqlalchemy import select, update

from .. import db, metrics
from ..config import settings
from ..pii import redact_body
from . import bola, classify, drift, inventory, models, notifier, plans
from .contract_v1 import BatchEnvelope, Event
from .inventory import Obs
from .security import AgentCtx
from .store import audit, parse_ts, tenant_settings, utcnow


class IngestError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: dict | None = None):
        super().__init__(message)
        self.status, self.code, self.message, self.headers = status, code, message, headers or {}


_lock = threading.Lock()
_buckets: dict[str, tuple[float, float]] = {}


def rate_allow(agent_key: str) -> bool:
    rate = settings.v1_agent_rate
    if rate <= 0:
        return True
    now, burst = time.monotonic(), rate * 2
    with _lock:
        tokens, last = _buckets.get(agent_key, (burst, now))
        tokens = min(burst, tokens + (now - last) * rate)
        if tokens < 1:
            _buckets[agent_key] = (tokens, now)
            return False
        _buckets[agent_key] = (tokens - 1, now)
        return True


def reset_limits() -> None:
    _buckets.clear()


def _reason(e: ValidationError) -> str:
    err = e.errors()[0]
    return ".".join(str(p) for p in err["loc"])[:120] + ": " + str(err["type"])    # never echo the offending value


def _persisted_payload(ev: Event, store_bodies: bool) -> str:
    d = ev.model_dump(mode="json", exclude_none=True)
    for part in ("request", "response"):
        if part in d:
            sample = d[part].pop("body_sample", None)
            if store_bodies and sample:
                d[part]["body_sample"] = redact_body(sample)[0]     # redact again: defence in depth
    return json.dumps(d, sort_keys=True, separators=(",", ":"))


def _obs(ev: Event, req_body: str | None, resp_body: str | None) -> Obs:
    return Obs(event_id=ev.event_id, agent_id=ev.agent_id, observed_at=parse_ts(ev.observed_at),
               service=ev.service.name or "default", method=ev.request.method, route=ev.request.route, host=ev.request.host,
               status=ev.response.status_code if ev.response else None, query_keys=list(ev.request.query_keys),
               principal_ref=ev.identity.principal_ref if ev.identity else None,
               object_refs=[o.ref for o in ev.request.object_refs],
               local_bola=ev.security_metadata.bola.model_dump() if ev.security_metadata.bola else None,
               source=ev.source, req_body=req_body, resp_body=resp_body)


def process(agent: AgentCtx, env: BatchEnvelope, tenant: dict, agent_version: str = "", ) -> dict:
    if env.tenant_id != agent.tenant_id or env.agent_id != agent.agent_id:
        audit(agent.tenant_id, f"agent:{agent.agent_id}", "ingest.scope_violation", env.batch_id,
              {"claimed_tenant": env.tenant_id[:64], "claimed_agent": env.agent_id[:128]})
        metrics.inc("shadowapi_v1_scope_violations_total")
        raise IngestError(403, "scope_mismatch", "batch tenant/agent do not match the credential")
    if len(env.events) > settings.v1_max_events:
        raise IngestError(413, "too_many_events", f"at most {settings.v1_max_events} events per batch")
    tid = agent.tenant_id
    cfg = tenant_settings(tenant)
    ignore = set(cfg["bola_ignore_principals"])
    retention = cfg["event_retention_days"] or settings.event_retention_days
    now = utcnow()
    valid: list[tuple[int, Event]] = []
    rejected: list[dict] = []
    for i, raw in enumerate(env.events):
        try:
            ev = Event.model_validate(raw)
        except ValidationError as e:
            rejected.append({"index": i, "event_id": str(raw.get("event_id", ""))[:36] if isinstance(raw, dict) else "", "reason": _reason(e)})
            continue
        why = None
        if ev.tenant_id != tid or ev.agent_id != agent.agent_id:
            why = "scope_mismatch"
        else:
            try:
                ts = parse_ts(ev.observed_at)
            except ValueError:
                ts = None
            if ts is None:
                why = "observed_at: invalid"
            elif ts > now + timedelta(minutes=10) or (retention and ts < now - timedelta(days=retention)):
                why = "observed_at: out_of_range"
        if why:
            rejected.append({"index": i, "event_id": ev.event_id, "reason": why})
        else:
            valid.append((i, ev))

    period = now.strftime("%Y-%m")
    changed_incidents: list[dict] = []
    new_findings: list[dict] = []
    accepted_new = 0
    with db.get_engine().begin() as c:
        if c.execute(select(models.batches.c.batch_id).where(models.batches.c.tenant_id == tid,
                                                              models.batches.c.batch_id == env.batch_id)).first():
            metrics.inc("shadowapi_v1_duplicate_batches_total")
            return {"batch_id": env.batch_id, "duplicate": True, "accepted": 0, "rejected": [], "server_time": now.isoformat()}
        limit = plans.get(tenant["plan"]).monthly_events
        used = c.execute(select(models.usage.c.events).where(models.usage.c.tenant_id == tid, models.usage.c.period == period)).scalar() or 0
        if limit is not None and used + len(valid) > limit:
            metrics.inc("shadowapi_v1_quota_rejections_total")
            raise IngestError(429, "quota_exceeded", f"monthly event quota of the {tenant['plan']} plan reached", {"Retry-After": "3600"})

        rows = [{"tenant_id": tid, "event_id": ev.event_id, "agent_id": ev.agent_id, "batch_id": env.batch_id,
                 "observed_at": parse_ts(ev.observed_at), "service": ev.service.name or "default", "method": ev.request.method,
                 "route": ev.request.route, "status": ev.response.status_code if ev.response else None,
                 "principal_ref": ev.identity.principal_ref if ev.identity else None,
                 "payload": _persisted_payload(ev, cfg["store_body_samples"])} for _, ev in valid]
        inserted: set[str] = set()
        if rows:
            res = c.execute(db._insert(models.events).on_conflict_do_nothing(index_elements=["tenant_id", "event_id"])
                            .returning(models.events.c.event_id), rows)
            inserted = {r[0] for r in res}
        new_events = [ev for _, ev in valid if ev.event_id in inserted]
        accepted_new = len(new_events)
        if new_events:
            obs = []
            for ev in new_events:
                rq = redact_body(ev.request.body_sample)[0] if ev.request.body_sample else None
                rp = redact_body(ev.response.body_sample)[0] if ev.response and ev.response.body_sample else None
                obs.append(_obs(ev, rq, rp))
            inventory.update(c, tid, obs)
            changed = inventory.update_schemas(c, tid, obs)
            classify.update(c, tid, changed)
            changed_incidents = bola.analyse(c, tid, obs, ignore)
            touched = {(o.method, o.route) for o in obs}
            new_findings = drift.evaluate(c, tid, touched=touched)
            hours: dict = {}
            for o in obs:
                h = o.observed_at.replace(minute=0, second=0, microsecond=0)
                a = hours.setdefault(h, [0, 0])
                a[0] += 1
                a[1] += 1 if (o.status or 0) >= 400 else 0
            hstmt = db._insert(models.hourly)
            c.execute(hstmt.on_conflict_do_update(index_elements=["tenant_id", "hour"], set_={
                "events": models.hourly.c.events + hstmt.excluded.events, "errors": models.hourly.c.errors + hstmt.excluded.errors}),
                [{"tenant_id": tid, "hour": h, "events": v[0], "errors": v[1]} for h, v in hours.items()])
            c.execute(db._insert(models.usage).on_conflict_do_update(
                index_elements=["tenant_id", "period"], set_={"events": models.usage.c.events + accepted_new}),
                {"tenant_id": tid, "period": period, "events": accepted_new})
        c.execute(db._insert(models.batches).on_conflict_do_nothing(), {
            "tenant_id": tid, "batch_id": env.batch_id, "agent_id": agent.agent_id, "received": len(env.events),
            "accepted": len(valid), "rejected": len(rejected), "received_at": now})
        mode = valid[0][1].observation_mode if valid else None
        c.execute(update(models.agents).where(models.agents.c.tenant_id == tid, models.agents.c.agent_id == agent.agent_id)
                  .values(last_seen=now, agent_version=agent_version[:64] or None, mode=mode))

    metrics.inc("shadowapi_v1_events_accepted_total", accepted_new)
    metrics.inc("shadowapi_v1_events_rejected_total", len(rejected))
    _notify(tenant, changed_incidents, new_findings)
    return {"batch_id": env.batch_id, "duplicate": False, "accepted": len(valid), "newly_stored": accepted_new,
            "rejected": rejected[:50], "rejected_count": len(rejected), "server_time": now.isoformat()}


def _notify(tenant: dict, incidents: list[dict], findings: list[dict]) -> None:
    for i in incidents:
        if i["created"] or i["escalated"]:
            metrics.inc("shadowapi_v1_incidents_total", level=i["level"])
            notifier.emit(tenant, "bola", f"{i['principal_ref']}:{i['route']}:{i['level']}",
                          f"BOLA/IDOR {i['level']} on {i['route']} (score {i['score']}, principal {i['principal_ref'][:8]}…)")
    for f in findings:
        if f["severity"] in ("critical", "high"):
            notifier.emit(tenant, "drift", f"{f['kind']}:{f['method']}:{f['route']}:{f['field']}",
                          f"Spec drift [{f['severity']}] {f['kind']} on {f['method']} {f['route']} {f['field']}".strip())
