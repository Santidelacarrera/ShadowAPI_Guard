"""Analysis of ingested events: the derivation shared by both ingestion modes, and the queue worker.

`ANALYSIS_MODE=sync` (default): ingestion derives everything inside its own transaction (what the tests
of phases 2-9 assert; simplest, exactly-once).

`ANALYSIS_MODE=async`: ingestion only validates, stores events, counts usage and enqueues a *pending*
row per newly inserted event; a worker (`run_once`, driven by the app lifespan) derives inventory,
schemas, classification, the BOLA graph and drift in arrival order, in its own transactions.

  * Ingestion latency no longer depends on analysis cost, and a slow analysis cannot make agents time out.
  * Idempotency is unchanged: only newly inserted events are enqueued, and a pending row is deleted in the
    same transaction that applies its effects, so a crash re-runs the batch instead of double counting it.
  * On PostgreSQL the claim uses `FOR UPDATE SKIP LOCKED`, so several workers/replicas can run safely.
  * A pending row that keeps failing is retried `MAX_ATTEMPTS` times and then discarded and counted
    (`shadowapi_v1_analysis_failures_total`): a poison event must not stall the tenant behind it.
  * Pending rows hold the already server-redacted body samples that schema inference needs; they are
    deleted as soon as they are processed, and swept after PENDING_TTL if the worker was stopped.
"""
import json
import logging
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, func, select, update
from sqlalchemy.engine import Connection
from sqlalchemy.exc import OperationalError

from .. import db, metrics
from . import bola, classify, drift, inventory, models
from .inventory import Obs
from .store import iso, parse_ts, tenant_settings, utcnow

log = logging.getLogger("saas.analysis")
MAX_ATTEMPTS = 3
PENDING_TTL = timedelta(days=2)


def derive(c: Connection, tenant_id: str, tenant: dict, obs: list[Obs]) -> tuple[list[dict], list[dict]]:
    """Apply the effects of `obs` (inventory, schemas, classification, access graph, drift). Returns
    (changed incidents, newly created drift findings) for notification after commit."""
    ignore = set(tenant_settings(tenant)["bola_ignore_principals"])
    inventory.update(c, tenant_id, obs)
    changed = inventory.update_schemas(c, tenant_id, obs)
    classify.update(c, tenant_id, changed)
    incidents = bola.analyse(c, tenant_id, obs, ignore)
    findings = drift.evaluate(c, tenant_id, touched={(o.method, o.route) for o in obs})
    return incidents, findings


# ---- (de)serialisation of an Obs for the queue --------------------------------------------------------------------------

def obs_to_json(o: Obs) -> str:
    d: dict[str, Any] = {k: getattr(o, k) for k in ("event_id", "agent_id", "service", "method", "route", "host", "status", "query_keys",
                                                     "principal_ref", "object_refs", "local_bola", "source", "req_body", "resp_body")}
    d["observed_at"] = iso(o.observed_at)
    return json.dumps(d, separators=(",", ":"))


def obs_from_json(s: str) -> Obs:
    d = json.loads(s)
    d["observed_at"] = parse_ts(d["observed_at"])
    return Obs(**d)


def enqueue(c: Connection, tenant_id: str, batch_id: str, obs: list[Obs]) -> None:
    now = utcnow()
    if obs:
        c.execute(models.pending.insert(), [{"tenant_id": tenant_id, "event_id": o.event_id, "batch_id": batch_id, "obs": obs_to_json(o),
                                             "attempts": 0, "created_at": now} for o in obs])


# ---- worker ------------------------------------------------------------------------------------------------------------

def run_once(limit: int = 500) -> int:
    """Process up to `limit` pending events (oldest first, tenant by tenant). Returns how many were handled."""
    ids: list[int] = []
    tid = ""
    tenant: dict | None = None
    incidents: list[dict] = []
    findings: list[dict] = []
    try:
        # Claim and apply in ONE transaction: the row locks are held until the effects are committed, so concurrent
        # workers (SKIP LOCKED on PostgreSQL) never process the same event, and a crash leaves the rows untouched.
        with db.get_engine().begin() as c:
            # Pick a tenant nobody else is working on. The tenant row is the mutex: analysis of ONE tenant must be sequential
            # (arrival order is part of the semantics, and concurrent workers on the same tenant deadlock on the shared
            # inventory/graph rows - found by scripts/load_multi.py with three replicas). Tenants are independent, so workers
            # (and replicas) still run in parallel across tenants.
            waiting = [r.tenant_id for r in c.execute(select(models.pending.c.tenant_id).order_by(models.pending.c.id).limit(2000))]
            rows: Any = []
            for cand in list(dict.fromkeys(waiting))[:50]:
                if c.execute(select(models.tenants.c.id).where(models.tenants.c.id == cand).with_for_update(skip_locked=True)).first() is None                         and c.execute(select(models.tenants.c.id).where(models.tenants.c.id == cand)).first() is not None:
                    continue                 # locked by another worker
                rows = c.execute(select(models.pending).where(models.pending.c.tenant_id == cand).order_by(models.pending.c.id)
                                 .limit(limit).with_for_update(skip_locked=True)).fetchall()
                if rows:
                    break
            if not rows:
                return 0
            tid = rows[0].tenant_id
            claimed = [r for r in rows if r.tenant_id == tid]
            ids = [r.id for r in claimed]
            t = c.execute(select(models.tenants).where(models.tenants.c.id == tid)).first()
            tenant = dict(t._mapping) if t else None
            if tenant is not None:
                # Derive batch by batch, in arrival order, exactly as the synchronous path does: several engines (the BOLA
                # ownership signal in particular) judge a batch against the state BEFORE it, so merging batches would
                # change the outcome.
                group: list[Obs] = []
                current = None
                for r in claimed:
                    if current is not None and r.batch_id != current:
                        inc, fnd = derive(c, tid, tenant, group)
                        incidents += inc
                        findings += fnd
                        group = []
                    current = r.batch_id
                    group.append(obs_from_json(r.obs))
                inc, fnd = derive(c, tid, tenant, group)
                incidents += inc
                findings += fnd
            c.execute(delete(models.pending).where(models.pending.c.id.in_(ids)))
    except OperationalError:
        # deadlock / serialization failure / lost connection: the transaction rolled back, nothing was applied. This is not a
        # "poison" event: retry later without spending one of its attempts (otherwise contention would silently drop data).
        log.warning("analysis transaction rolled back for tenant %s (%d events); will retry", tid, len(ids), exc_info=True)
        metrics.inc("shadowapi_v1_analysis_retries_total", 1)
        return 0
    except Exception:
        log.exception("analysis failed for tenant %s (%d events)", tid, len(ids))
        if ids:
            _record_failure(ids)
        return len(ids)
    metrics.inc("shadowapi_v1_analysis_processed_total", len(ids))
    if tenant is not None:
        from .ingest_v1 import _notify
        _notify(tenant, incidents, findings)
    return len(ids)


def _record_failure(ids: list[int]) -> None:
    """Count the failed attempt; rows that exhausted their attempts are discarded (and counted)."""
    with db.get_engine().begin() as c:
        c.execute(update(models.pending).where(models.pending.c.id.in_(ids)).values(attempts=models.pending.c.attempts + 1))
        dead = [r.id for r in c.execute(select(models.pending.c.id).where(models.pending.c.id.in_(ids),
                                                                          models.pending.c.attempts >= MAX_ATTEMPTS))]
        if dead:
            c.execute(delete(models.pending).where(models.pending.c.id.in_(dead)))
            metrics.inc("shadowapi_v1_analysis_failures_total", len(dead))
            log.error("discarded %d events after %d failed analysis attempts", len(dead), MAX_ATTEMPTS)


def drain(max_rounds: int = 10_000) -> int:
    """Process everything currently pending (tests, shutdown, maintenance)."""
    total = 0
    for _ in range(max_rounds):
        n = run_once()
        if not n:
            break
        total += n
    return total


def backlog(tenant_id: str | None = None) -> dict:
    with db.get_engine().connect() as c:
        q = select(func.count(), func.min(models.pending.c.created_at))
        if tenant_id:
            q = q.where(models.pending.c.tenant_id == tenant_id)
        n, oldest = c.execute(q).one()
    from .store import as_utc
    lag = (utcnow() - as_utc(oldest)).total_seconds() if oldest else 0.0
    return {"pending": n, "oldest_lag_seconds": round(lag, 1)}


def sweep() -> int:
    """Delete pending rows older than PENDING_TTL (a worker that was stopped for days must not keep PII-adjacent data)."""
    with db.get_engine().begin() as c:
        n = c.execute(delete(models.pending).where(models.pending.c.created_at < utcnow() - PENDING_TTL)).rowcount
    if n:
        metrics.inc("shadowapi_v1_analysis_failures_total", n)
    return n

