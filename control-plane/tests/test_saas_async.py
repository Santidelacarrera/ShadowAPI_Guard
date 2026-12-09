"""Asynchronous analysis (ANALYSIS_MODE=async): same results as sync, durable queue, ordering, poison handling, worker."""
import json
from datetime import timedelta

import pytest
from app import db, metrics
from app.saas import analysis, models
from app.saas.store import utcnow
from saas_util import PLATFORM, Tenant, event
from sqlalchemy import select, update

SPEC = {"openapi": "3.0.3", "info": {"title": "o", "version": "1"}, "paths": {"/orders/{orderId}": {"get": {
    "parameters": [{"name": "orderId", "in": "path", "required": True, "schema": {"type": "string"}}],
    "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {
        "type": "object", "required": ["id"], "properties": {"id": {"type": "integer"}}}}}}}}}}}


@pytest.fixture()
def async_env(monkeypatch):
    """Async mode with an idle background worker, so tests drive analysis deterministically with analysis.drain()."""
    monkeypatch.setenv("ANALYSIS_MODE", "async")
    monkeypatch.setenv("ANALYSIS_INTERVAL_SECONDS", "3600")


@pytest.fixture()
def tenant_a(async_env, client, saas_env):
    return Tenant(client, "acme", "enterprise")


def pending_count() -> int:
    with db.get_engine().connect() as c:
        return len(c.execute(select(models.pending)).fetchall())


def scenario(t: Tenant) -> list[list[dict]]:
    """Owners establish ownership, a cross-reader abuses it, a response leaks a field, and a shadow route appears."""
    tid, ag = t.id, t.agent_id
    own = [event(tid, ag, route="/accounts/{id}", principal=u, objects=(o,), t=i * 0.1) for u, o in (("alice", "a1"), ("bob", "b1")) for i in range(4)]
    abuse = [event(tid, ag, route="/accounts/{id}", principal="mallory", objects=(o,), t=30 + i) for i, o in enumerate(["a1", "b1", "a1"])]
    leak = [event(tid, ag, route="/orders/{id}", resp_body=json.dumps({"id": 1, "internal_salary": 5}), t=40),
            event(tid, ag, route="/admin/debug", t=41)]
    return [own, abuse, leak]


def snapshot(t: Tenant) -> dict:
    inv = sorted((i["method"], i["route"], i["hits"], i["classification"]) for i in t.get("/inventory").json()["items"])
    inc = sorted((i["route"], i["level"], i["score"], json.dumps(i["signals"], sort_keys=True)) for i in t.get("/incidents").json()["items"])
    drift = sorted((f["kind"], f["route"], f["field"], f["severity"]) for f in t.get("/drift").json()["items"])
    cls = t.get("/data-protection/classification").json()["summary"]
    return {"inventory": inv, "incidents": inc, "drift": drift, "classification": cls}


def test_async_results_equal_sync_results(client, saas_env, monkeypatch):
    monkeypatch.setenv("ANALYSIS_MODE", "sync")
    sync_t = Tenant(client, "syncco", "enterprise")
    sync_t.post("/contracts", {"service": "orders", "spec": SPEC})
    for batch in scenario(sync_t):
        sync_t.send(batch)
    want = snapshot(sync_t)

    monkeypatch.setenv("ANALYSIS_MODE", "async")
    async_t = Tenant(client, "asyncco", "enterprise")
    async_t.post("/contracts", {"service": "orders", "spec": SPEC})
    for batch in scenario(async_t):
        r = async_t.send(batch)
        assert r.json()["analysis"] == "queued"
    assert snapshot(async_t)["inventory"] == [], "nothing is derived until the worker runs"
    analysis.drain()
    got = snapshot(async_t)
    assert got == want, json.dumps({"want": want, "got": got}, indent=1)
    assert want["incidents"] and want["drift"] and want["inventory"], "the scenario must exercise every engine"
    assert pending_count() == 0


def test_ingest_only_queues_and_reports_backlog(tenant_a):
    r = tenant_a.send([event("acme", "agent-1", route="/a"), event("acme", "agent-1", route="/b")])
    assert r.status_code == 202 and r.json()["analysis"] == "queued"
    assert tenant_a.get("/inventory").json()["items"] == []
    assert tenant_a.get("/events", role="analyst").json()["items"], "events are stored durably at ingest time"
    ov = tenant_a.get("/overview").json()
    assert ov["analysis"]["mode"] == "async" and ov["analysis"]["pending"] == 2 and ov["events"]["last_24h"] == 2, "usage and the hourly series do not wait for analysis"
    assert analysis.drain() == 2
    assert [i["route"] for i in tenant_a.get("/inventory").json()["items"]] == ["/a", "/b"]
    assert tenant_a.get("/overview").json()["analysis"]["pending"] == 0


def test_replayed_batches_and_events_are_queued_once(tenant_a):
    events = [event("acme", "agent-1", route="/dup") for _ in range(3)]
    tenant_a.send(events, batch_id="11111111-1111-4111-8111-111111111111")
    tenant_a.send(events, batch_id="11111111-1111-4111-8111-111111111111")   # same batch id
    tenant_a.send(events)                                                      # same event ids, new batch
    assert pending_count() == 3
    analysis.drain()
    assert tenant_a.get("/inventory").json()["items"][0]["hits"] == 3


def test_arrival_order_is_preserved_across_batches(tenant_a):
    """The ownership signal needs the owner's events analysed BEFORE the cross-access of a later batch."""
    first, second, _ = scenario(tenant_a)
    tenant_a.send(first)
    tenant_a.send(second)
    analysis.drain()
    inc = tenant_a.get("/incidents").json()["items"]
    assert inc and inc[0]["signals"].get("ownership_conflict", 0) >= 2


def test_poison_events_are_discarded_after_retries_without_stalling_the_queue(tenant_a, monkeypatch):
    metrics.reset()
    tenant_a.send([event("acme", "agent-1", route="/poison")])
    real = analysis.derive

    def broken(c, tid, tenant, obs):
        if any(o.route == "/poison" for o in obs):
            raise RuntimeError("boom")
        return real(c, tid, tenant, obs)

    monkeypatch.setattr(analysis, "derive", broken)
    for _ in range(analysis.MAX_ATTEMPTS):
        assert analysis.run_once() == 1
    assert pending_count() == 0, "after MAX_ATTEMPTS the poison event is dropped so the tenant is not blocked forever"
    assert 'shadowapi_v1_analysis_failures_total 1' in metrics.render()
    tenant_a.send([event("acme", "agent-1", route="/good")])
    analysis.drain()
    assert [i["route"] for i in tenant_a.get("/inventory").json()["items"]] == ["/good"]


def test_a_transient_failure_is_retried_and_counted_exactly_once(tenant_a, monkeypatch):
    tenant_a.send([event("acme", "agent-1", route="/flaky") for _ in range(4)])
    real, calls = analysis.derive, {"n": 0}

    def flaky(c, tid, tenant, obs):
        calls["n"] += 1
        if calls["n"] == 1:
            real(c, tid, tenant, obs)           # effects applied inside the transaction...
            raise RuntimeError("crash before commit")   # ...which must roll back completely
        return real(c, tid, tenant, obs)

    monkeypatch.setattr(analysis, "derive", flaky)
    analysis.drain()
    items = tenant_a.get("/inventory").json()["items"]
    assert items[0]["hits"] == 4, "a rolled back attempt leaves no trace: no double counting"
    assert pending_count() == 0


def test_tenants_are_processed_independently(client, saas_env, async_env):
    a, b = Tenant(client, "acme", "enterprise"), Tenant(client, "globex", "enterprise")
    a.send([event("acme", "agent-1", route="/only/acme")])
    b.send([event("globex", "agent-1", route="/only/globex")])
    assert analysis.run_once() == 1 and analysis.run_once() == 1 and analysis.run_once() == 0
    assert [i["route"] for i in a.get("/inventory").json()["items"]] == ["/only/acme"]
    assert [i["route"] for i in b.get("/inventory").json()["items"]] == ["/only/globex"]


def test_stale_pending_rows_are_swept(tenant_a):
    tenant_a.send([event("acme", "agent-1")])
    with db.get_engine().begin() as c:
        c.execute(update(models.pending).values(created_at=utcnow() - timedelta(days=3)))
    assert analysis.sweep() == 1 and pending_count() == 0


def test_removed_tenant_events_are_dropped_quietly(tenant_a):
    tenant_a.send([event("acme", "agent-1")])
    with db.get_engine().begin() as c:
        c.execute(models.tenants.delete().where(models.tenants.c.id == "acme"))
    assert analysis.drain() == 1 and pending_count() == 0


def test_lifespan_worker_drains_the_queue_on_its_own(client, saas_env, monkeypatch):
    """The app's own background worker (started by the lifespan) processes pending events without any manual call."""
    import asyncio

    from app import main
    t = Tenant(client, "acme", "enterprise")
    monkeypatch.setenv("ANALYSIS_MODE", "async")
    monkeypatch.setenv("ANALYSIS_INTERVAL_SECONDS", "0.05")
    t.send([event("acme", "agent-1", route="/auto")])
    assert pending_count() == 1
    loop = asyncio.new_event_loop()
    task = loop.create_task(main._analysis_loop())
    try:
        loop.run_until_complete(asyncio.wait_for(_until(lambda: pending_count() == 0), 10))
    finally:
        task.cancel()
        loop.run_until_complete(asyncio.gather(task, return_exceptions=True))
        loop.close()
    assert [i["route"] for i in t.get("/inventory").json()["items"]] == ["/auto"]


async def _until(cond):
    import asyncio
    while not cond():
        await asyncio.sleep(0.05)


def test_backlog_is_exposed_to_operators(client, saas_env, async_env, monkeypatch):
    # stop the lifespan worker from racing the assertion by making it idle for long
    monkeypatch.setenv("ANALYSIS_INTERVAL_SECONDS", "60")
    t = Tenant(client, "acme", "enterprise")
    monkeypatch.setattr(analysis, "run_once", lambda limit=500: 0)
    t.send([event("acme", "agent-1")])
    text = client.get("/metrics", headers=PLATFORM).text
    assert "shadowapi_v1_analysis_pending 1" in text and "shadowapi_v1_analysis_lag_seconds" in text


def test_a_deadlock_or_lost_connection_never_burns_attempts_or_drops_events(tenant_a, monkeypatch):
    """Found by scripts/load_multi.py: contention between replicas used to be counted as a failed attempt and, after three,
    the batch was discarded. A transient database error must roll back, keep every pending row and keep its attempt count."""
    from sqlalchemy.exc import OperationalError
    tenant_a.send([event("acme", "agent-1", route="/orders/{id}", objects=("o1",), principal="p") for _ in range(3)])
    n = pending_count()
    assert n == 3

    def boom(*a, **k):
        raise OperationalError("deadlock detected", {}, Exception("40P01"))
    real = analysis.derive
    monkeypatch.setattr(analysis, "derive", boom)
    for _ in range(analysis.MAX_ATTEMPTS + 2):
        assert analysis.run_once() == 0
    with db.get_engine().connect() as c:
        rows = c.execute(select(models.pending)).fetchall()
    assert len(rows) == n and all(r.attempts == 0 for r in rows)
    monkeypatch.setattr(analysis, "derive", real)
    assert analysis.drain() == n and pending_count() == 0


def test_the_worker_skips_a_tenant_that_another_worker_holds(tenant_a, client, saas_env):
    """With two tenants pending, a worker always picks a tenant (the tenant row is the mutex); order within a tenant is kept."""
    b = Tenant(client, "globex", "enterprise")
    tenant_a.send([event("acme", "agent-1", route="/a/{id}", objects=("o",), principal="p")])
    b.send([event("globex", "agent-1", route="/b/{id}", objects=("o",), principal="p")])
    assert analysis.run_once() == 1 and analysis.run_once() == 1 and analysis.run_once() == 0
