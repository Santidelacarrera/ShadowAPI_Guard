"""Phase 2: v1 ingestion — authentication, scope, validation, idempotency, quotas, privacy of what is stored."""
import json
import threading
import time
from datetime import timedelta

from sqlalchemy import select

from app import db
from app.saas import models, plans, retention
from app.saas.store import utcnow
from saas_util import batch, event, ref


def count(table, **where):
    with db.get_engine().connect() as c:
        q = select(table)
        for k, v in where.items():
            q = q.where(table.c[k] == v)
        return len(c.execute(q).fetchall())


def test_accepts_and_stores_valid_batch(acme):
    r = acme.send([event("acme", "agent-1", principal="alice", objects=("o1",)), event("acme", "agent-1", route="/health")])
    assert r.status_code == 202, r.text
    body = r.json()
    assert body["accepted"] == 2 and body["newly_stored"] == 2 and not body["rejected"] and not body["duplicate"]
    assert count(models.events, tenant_id="acme") == 2


def test_requires_agent_credential(client, acme):
    b = json.dumps(batch("acme", "agent-1", [event("acme", "agent-1")]))
    assert client.post("/v1/events", content=b).status_code == 401
    assert client.post("/v1/events", content=b, headers={"Authorization": "Bearer sak_nope"}).status_code == 401
    # a tenant *user* token is not an agent credential, and vice versa
    assert client.post("/v1/events", content=b, headers=acme.admin).status_code == 401
    assert client.get("/v1/tenants/acme/inventory", headers=acme.agent).status_code == 403


def test_revoked_agent_and_rotation(client, acme):
    assert acme.send([event("acme", "agent-1")]).status_code == 202
    old = acme.agent
    rot = client.post("/v1/tenants/acme/agents/agent-1/rotate", headers=acme.admin).json()
    assert rot["api_key"] != acme.agent_key and rot["policy_key"] != acme.policy_key
    body = json.dumps(batch("acme", "agent-1", [event("acme", "agent-1")]))
    assert client.post("/v1/events", content=body, headers=old).status_code == 401
    acme.agent = {"Authorization": "Bearer " + rot["api_key"]}
    assert acme.send([event("acme", "agent-1")]).status_code == 202
    assert client.delete("/v1/tenants/acme/agents/agent-1", headers=acme.admin).status_code == 200
    assert acme.send([event("acme", "agent-1")]).status_code == 401


def test_credential_decides_scope_not_the_payload(client, acme, globex):
    """Acme's agent claims to be globex in the batch, in the headers and in an event: nothing lands in globex."""
    evil = batch("globex", "agent-1", [event("globex", "agent-1")])
    r = client.post("/v1/events", content=json.dumps(evil), headers={**acme.agent})
    assert r.status_code == 403 and r.json()["error"] == "scope_mismatch"
    r = acme.send([event("acme", "agent-1")], headers={"X-ShadowAPI-Tenant": "globex"})
    assert r.status_code == 403
    mixed = acme.send([event("acme", "agent-1"), event("globex", "agent-1", route="/stolen")])
    assert mixed.status_code == 202 and mixed.json()["rejected_count"] == 1 and mixed.json()["rejected"][0]["reason"] == "scope_mismatch"
    assert count(models.events, tenant_id="globex") == 0
    assert count(models.events, tenant_id="acme") == 1
    assert count(models.audit_log, tenant_id="acme", action="ingest.scope_violation") == 1


def test_idempotent_replay_does_not_double_count(acme):
    events = [event("acme", "agent-1", principal="alice", objects=("o1",), route="/users/{id}") for _ in range(3)]
    r1 = acme.send(events, batch_id="11111111-1111-4111-8111-111111111111")
    r2 = acme.send(events, batch_id="11111111-1111-4111-8111-111111111111")
    assert r1.status_code == 202 and r2.status_code == 200 and r2.json()["duplicate"] is True
    assert acme.get("/inventory").json()["items"][0]["hits"] == 3
    # same events in a *new* batch (agent restarted and re-sent): event ids dedupe, derived data unchanged
    r3 = acme.send(events)
    assert r3.status_code == 202 and r3.json()["newly_stored"] == 0
    assert acme.get("/inventory").json()["items"][0]["hits"] == 3
    assert acme.get("/usage").json()["events"] == 3


def test_partial_acceptance_reports_reasons_without_echoing_values(acme):
    good = event("acme", "agent-1")
    bad_method = event("acme", "agent-1", method="get")
    bad_route = event("acme", "agent-1", route="/a?token=SECRETVALUE")
    bad_header = event("acme", "agent-1")
    bad_header["request"]["headers"] = {"authorization": "Bearer SECRETVALUE"}
    future = event("acme", "agent-1", t=3600 * 5)
    r = acme.send([good, bad_method, bad_route, bad_header, future])
    body = r.json()
    assert r.status_code == 202 and body["accepted"] == 1 and body["rejected_count"] == 4
    assert "SECRETVALUE" not in r.text
    assert {x["index"] for x in body["rejected"]} == {1, 2, 3, 4}


def test_rejects_unknown_major_and_garbage(client, acme):
    b = batch("acme", "agent-1", [event("acme", "agent-1")])
    b["schema_version"] = "2.0"
    assert client.post("/v1/events", content=json.dumps(b), headers=acme.agent).status_code == 422
    assert client.post("/v1/events", content=b"not json", headers=acme.agent).status_code == 422
    empty = {**b, "schema_version": "1.0", "events": []}
    assert client.post("/v1/events", content=json.dumps(empty), headers=acme.agent).status_code == 422


def test_forward_compatible_minor_and_unknown_fields(acme):
    e = event("acme", "agent-1")
    e["schema_version"] = "1.4"
    e["future_field"] = {"x": 1}
    e["request"]["future"] = True
    assert acme.send([e]).json()["accepted"] == 1


def test_replay_window_and_idempotency_key(acme):
    r = acme.send([event("acme", "agent-1")], headers={"X-ShadowAPI-Timestamp": str(int(time.time()) - 3600)})
    assert r.status_code == 401
    r = acme.send([event("acme", "agent-1")], headers={"Idempotency-Key": "22222222-2222-4222-8222-222222222222"})
    assert r.status_code == 400
    assert acme.send([event("acme", "agent-1")], headers={"X-ShadowAPI-Timestamp": "abc"}).status_code == 400


def test_body_size_and_event_count_limits(client, acme, monkeypatch):
    monkeypatch.setenv("V1_MAX_BODY_BYTES", "2000")
    big = json.dumps(batch("acme", "agent-1", [event("acme", "agent-1", req_body="x" * 5000)]))
    assert client.post("/v1/events", content=big, headers=acme.agent).status_code == 413
    monkeypatch.setenv("V1_MAX_BODY_BYTES", str(10 * 1024 * 1024))
    monkeypatch.setenv("V1_MAX_EVENTS", "2")
    r = acme.send([event("acme", "agent-1") for _ in range(3)])
    assert r.status_code == 413 and r.json()["error"] == "too_many_events"


def test_per_agent_rate_limit(acme, monkeypatch):
    monkeypatch.setenv("V1_AGENT_RATE_LIMIT", "1")
    codes = [acme.send([event("acme", "agent-1")]).status_code for _ in range(6)]
    assert 429 in codes and codes[0] == 202


def test_growth_quota_is_enforced_centrally(globex, monkeypatch):
    monkeypatch.setitem(plans.PLANS, "growth", plans.Plan("growth", 350, 5, 20, plans.PLANS["growth"].features))
    assert globex.send([event("globex", "agent-1") for _ in range(4)]).status_code == 202
    r = globex.send([event("globex", "agent-1") for _ in range(3)])
    assert r.status_code == 429 and r.json()["error"] == "quota_exceeded" and r.headers["retry-after"]
    assert globex.get("/usage").json()["remaining"] == 1


def test_enterprise_has_no_event_cap(acme):
    u = acme.get("/usage").json()
    assert u["limit"] is None and u["remaining"] is None and u["plan"] == "enterprise"


def test_stored_payload_has_no_bodies_by_default(client, acme):
    e = event("acme", "agent-1", method="POST", route="/orders", req_body='{"note":"hola@example.com"}', resp_body='{"id":1}')
    assert acme.send([e]).status_code == 202
    dump = json.dumps(acme.get("/events", role="analyst").json())
    assert "body_sample" not in dump and "hola@example.com" not in dump
    # opt-in: stored, and re-redacted server side
    assert client.put("/v1/tenants/acme/settings", json={"store_body_samples": True}, headers=acme.admin).status_code == 200
    acme.send([event("acme", "agent-1", method="POST", route="/orders", req_body='{"note":"hola@example.com"}')])
    dump = json.dumps(acme.get("/events", role="analyst").json())
    assert "hola@example.com" not in dump and "REDACTED:EMAIL" in dump


def test_right_to_erasure_by_pseudonym(client, acme):
    acme.send([event("acme", "agent-1", principal="alice", objects=("o1",)), event("acme", "agent-1", principal="bob", objects=("o2",))])
    alice = ref("p:alice")
    r = client.delete(f"/v1/tenants/acme/principals/{alice}", headers=acme.admin)
    assert r.status_code == 200 and r.json()["deleted"]["events"] == 1
    assert count(models.events, tenant_id="acme") == 1
    assert client.delete(f"/v1/tenants/acme/principals/{alice}", headers=acme.tokens["analyst"]).status_code == 403
    assert client.delete("/v1/tenants/acme/principals/not-a-ref", headers=acme.admin).status_code == 422


def test_retention_prunes_old_events(acme):
    acme.send([event("acme", "agent-1")])
    with db.get_engine().begin() as c:
        c.execute(models.events.update().values(observed_at=utcnow() - timedelta(days=45)))
    out = retention.prune()
    assert out["events"] == 1 and count(models.events) == 0


def test_agent_last_seen_updates(client, acme):
    acme.send([event("acme", "agent-1", mode="proxy")])
    a = client.get("/v1/tenants/acme/agents", headers=acme.tokens["viewer"]).json()[0]
    assert a["online"] is True and a["mode"] == "proxy"


def test_concurrent_identical_batches_are_exactly_once(acme):
    events = [event("acme", "agent-1", route="/concurrent") for _ in range(20)]
    bid = "33333333-3333-4333-8333-333333333333"
    codes: list[int] = []

    def go():
        codes.append(acme.send(events, batch_id=bid).status_code)

    ts = [threading.Thread(target=go) for _ in range(4)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert 202 in codes
    assert acme.get("/inventory").json()["items"][0]["hits"] == 20
