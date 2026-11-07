"""Stateful (model-based) fuzzing of the SaaS business logic.

Hypothesis drives random sequences of real API calls against two tenants — send batches, replay batches, publish contracts,
decide incidents, rotate agent keys — while a tiny model of what *should* be true is kept on the side. After every step the
invariants below must hold; Hypothesis shrinks any violation to a minimal sequence. This goes beyond the parser/validator
fuzzers: it exercises idempotency, quota accounting, tenant isolation, the human-only BOLA confirmation rule and credential
rotation together.
"""
import os
import tempfile
import uuid
from collections import Counter

from hypothesis import HealthCheck, settings
from hypothesis import event as note
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, precondition, rule
from saas_util import SECRET_KEY, Tenant, event

TENANTS = ("alpha", "beta")
ROUTES = ("/users/{id}", "/orders/{id}", "/orders/{id}/items", "/admin/export", "/health")
METHODS = ("GET", "POST", "PUT", "DELETE")
STATUSES = (200, 201, 204, 401, 403, 404, 500, None)
ENV = {"API_KEY": "platform-key", "SAAS_SECRET_KEY": SECRET_KEY, "V1_AGENT_RATE_LIMIT": "0", "ANALYSIS_MODE": "sync"}


def spec(paths):
    return {"openapi": "3.0.3", "info": {"title": "t", "version": "1"},
            "paths": {p.replace("{id}", "{id}"): {"get": {"responses": {"200": {"description": "ok"}}}} for p in paths}}


class SaaS(RuleBasedStateMachine):
    def __init__(self):
        super().__init__()
        from app import clickhouse, db
        from conftest import FakeClickHouse
        from fastapi.testclient import TestClient
        self._old = {k: os.environ.get(k) for k in (*ENV, "DATABASE_URL")}
        os.environ.update(ENV)
        self._dir = tempfile.TemporaryDirectory()
        os.environ["DATABASE_URL"] = f"sqlite+pysqlite:///{self._dir.name}/s.db"
        db.reset_engine()
        db.init_db()
        clickhouse.set_clickhouse(clickhouse.ClickHouse(transport=FakeClickHouse()))
        from app.saas import ingest_v1, notifier
        ingest_v1.reset_limits()
        notifier.reset()
        import app.main
        self.client = TestClient(app.main.app)
        self.client.__enter__()
        self.t = {n: Tenant(self.client, n, "enterprise") for n in TENANTS}
        self.stored: dict[str, set[str]] = {n: set() for n in TENANTS}
        self.hits: dict[str, Counter] = {n: Counter() for n in TENANTS}
        self.principals: dict[str, set[str]] = {n: set() for n in TENANTS}
        self.batches: dict[str, list[tuple[str, list[dict]]]] = {n: [] for n in TENANTS}
        self.decided: dict[str, set[int]] = {n: set() for n in TENANTS}
        self.clock = 0.0
        self.old_keys: dict[str, list[dict]] = {n: [] for n in TENANTS}

    def teardown(self):
        from app import clickhouse, db
        self.client.__exit__(None, None, None)
        db.reset_engine()
        clickhouse.set_clickhouse(None)
        self._dir.cleanup()
        for k, v in self._old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    # ---- actions ----------------------------------------------------------------------------------------------------------------

    def _send(self, tenant, built):
        for e in built:
            ident = e.get("identity")
            if ident:
                self.principals[tenant].add(ident["principal_ref"])
        bid = str(uuid.uuid4())
        r = self.t[tenant].send(built, batch_id=bid)
        assert r.status_code == 202, r.text
        body = r.json()
        assert body["accepted"] == len(built) and body["newly_stored"] == len(built) and not body["duplicate"], body
        self.batches[tenant].append((bid, built))
        for e in built:
            self.stored[tenant].add(e["event_id"])
            self.hits[tenant][(e["request"]["method"], e["request"]["route"])] += 1

    @rule(tenant=st.sampled_from(TENANTS),
          evs=st.lists(st.tuples(st.sampled_from(METHODS), st.sampled_from(ROUTES), st.sampled_from(STATUSES), st.integers(1, 3), st.integers(1, 4)),
                       min_size=1, max_size=8))
    def send_new_batch(self, tenant, evs):
        built = []
        for method, route, status, p, o in evs:
            self.clock += 1.0
            built.append(event(tenant, "agent-1", method=method, route=route, status=status, principal=f"{tenant}-p{p}",
                               objects=(f"{tenant}-o{o}",) if "{id}" in route else (), t=self.clock - 600))
        self._send(tenant, built)

    @rule(tenant=st.sampled_from(TENANTS), n=st.integers(1, 6))
    def agent_reports_a_local_bola_violation(self, tenant, n):
        v = {"violation": True, "rule": "/accounts/{id}", "param": "id", "claim": "sub"}
        self.clock += n
        self._send(tenant, [event(tenant, "agent-1", route="/accounts/{id}/statements", principal=f"{tenant}-mallory", objects=(f"{tenant}-x{i}",),
                                  bola=v, t=self.clock - 600 + i) for i in range(n)])

    @rule(tenant=st.sampled_from(TENANTS), stolen=st.integers(1, 5))
    def an_attacker_reads_objects_another_user_owns(self, tenant, stolen):
        self.clock += 20
        route = "/accounts/{id}/statements"
        own = [event(tenant, "agent-1", route=route, principal=f"{tenant}-alice", objects=(f"{tenant}-a{o}",), t=self.clock - 600 + o * 0.1 + i * 0.01)
               for o in range(stolen) for i in range(4)]
        theft = [event(tenant, "agent-1", route=route, principal=f"{tenant}-eve", objects=(f"{tenant}-a{o}",), t=self.clock - 580 + o) for o in range(stolen)]
        self._send(tenant, own)
        self._send(tenant, theft)

    @precondition(lambda self: any(self.batches[n] for n in TENANTS))
    @rule(data=st.data())
    def replay_a_batch(self, data):
        tenant = data.draw(st.sampled_from([n for n in TENANTS if self.batches[n]]))
        bid, built = data.draw(st.sampled_from(self.batches[tenant]))
        r = self.t[tenant].send(built, batch_id=bid)
        assert r.status_code == 200 and r.json()["duplicate"] is True, r.text      # nothing is counted twice

    @precondition(lambda self: any(self.batches[n] for n in TENANTS))
    @rule(data=st.data())
    def replay_events_in_a_new_batch(self, data):
        """Same event ids, different batch id: events dedupe individually, usage is not inflated."""
        tenant = data.draw(st.sampled_from([n for n in TENANTS if self.batches[n]]))
        _, built = data.draw(st.sampled_from(self.batches[tenant]))
        r = self.t[tenant].send(built, batch_id=str(uuid.uuid4()))
        assert r.status_code == 202 and r.json()["newly_stored"] == 0, r.text

    @rule(tenant=st.sampled_from(TENANTS), paths=st.lists(st.sampled_from(ROUTES), min_size=1, max_size=4, unique=True))
    def publish_contract(self, tenant, paths):
        r = self.t[tenant].post("/contracts", {"service": "orders", "version": str(uuid.uuid4())[:8], "source_ref": "ci", "spec": spec(paths)})
        assert r.status_code in (200, 201), r.text

    @rule(tenant=st.sampled_from(TENANTS), verdict=st.sampled_from(["confirm", "dismiss", "reopen"]), pick=st.integers(0, 50))
    def decide_an_incident(self, tenant, verdict, pick):
        items = self.t[tenant].get("/incidents").json()["items"]
        if not items:
            return
        inc = items[pick % len(items)]
        r = self.t[tenant].post(f"/incidents/{inc['id']}/decision", {"decision": verdict, "note": "fuzz"}, role="analyst")
        assert r.status_code in (200, 409, 422), r.text
        if r.status_code == 200 and verdict == "confirm":
            # "reopen" returns the status to open but keeps the level a human gave it, so this set only ever grows:
            # the invariant is "the *engine* never produces `confirmed`", not "confirmed always means currently decided"
            self.decided[tenant].add(inc["id"])

    @rule(tenant=st.sampled_from(TENANTS))
    def rotate_the_agent_key(self, tenant):
        t = self.t[tenant]
        r = self.client.post(f"/v1/tenants/{tenant}/agents/agent-1/rotate", headers=t.admin)
        assert r.status_code == 200, r.text
        self.old_keys[tenant].append(t.agent)
        t.agent = {"Authorization": "Bearer " + r.json()["api_key"]}

    @precondition(lambda self: any(self.old_keys[n] for n in TENANTS))
    @rule(data=st.data())
    def a_rotated_key_is_dead_and_never_crosses_tenants(self, data):
        tenant = data.draw(st.sampled_from([n for n in TENANTS if self.old_keys[n]]))
        other = [n for n in TENANTS if n != tenant][0]
        old = data.draw(st.sampled_from(self.old_keys[tenant]))
        e = event(tenant, "agent-1", t=-1)
        assert self.t[tenant].send([e], headers=old).status_code in (401, 403), "rotated key still works"
        # tenant A's current key presented for tenant B's identity must never ingest into B
        crossing = self.t[other].send([event(other, "agent-1", t=-1)], headers=self.t[tenant].agent)
        assert crossing.status_code in (401, 403), crossing.text

    @rule(tenant=st.sampled_from(TENANTS))
    def foreign_tokens_see_nothing(self, tenant):
        other = [n for n in TENANTS if n != tenant][0]
        for path in ("/events", "/inventory", "/incidents", "/drift", "/usage", "/audit"):
            r = self.client.get(f"/v1/tenants/{tenant}{path}", headers=self.t[other].admin)
            assert r.status_code in (401, 403), (path, r.status_code)

    # ---- invariants -------------------------------------------------------------------------------------------------------------

    @invariant()
    def usage_counts_each_distinct_event_exactly_once(self):
        for n in TENANTS:
            u = self.t[n].get("/usage").json()
            assert u["events"] == len(self.stored[n]), (n, u["events"], len(self.stored[n]))

    @invariant()
    def events_are_only_ever_the_tenants_own(self):
        for n in TENANTS:
            items = self.t[n].get("/events", role="analyst", params={"limit": 500}).json()["items"]
            ids = {i["event_id"] for i in items}
            assert ids <= self.stored[n], f"{n} sees events it never sent"
            assert len(ids) == min(len(self.stored[n]), 500)
            other = [x for x in TENANTS if x != n][0]
            assert not (ids & self.stored[other])

    @invariant()
    def inventory_hits_equal_what_was_accepted(self):
        for n in TENANTS:
            inv = self.t[n].get("/inventory", params={"include_noise": "true"}).json()["items"]
            got = Counter()
            for i in inv:
                got[(i["method"], i["route"])] += i["hits"]
            assert got == self.hits[n], (n, dict(got), dict(self.hits[n]))

    @invariant()
    def incidents_belong_to_the_tenant_and_confirmation_is_human_only(self):
        for n in TENANTS:
            items = self.t[n].get("/incidents", params={"limit": 500}).json()["items"]
            note("state: incidents present" if items else "state: no incidents")
            for i in items:
                assert i["principal_ref"] in self.principals[n], f"{n} has an incident about a principal it never saw"
                if i["level"] == "confirmed" or i["status"] == "confirmed":
                    assert i["id"] in self.decided[n], "an incident became confirmed without a human decision"

    @invariant()
    def drift_only_mentions_routes_the_tenant_knows(self):
        for n in TENANTS:
            known = {r for _, r in self.hits[n]}
            note("state: drift findings present" if self.t[n].get("/drift", params={"status": "open"}).json()["items"] else "state: no drift")
            for f in self.t[n].get("/drift", params={"status": "open"}).json()["items"]:
                assert f["route"] in known | set(ROUTES), f

    @invariant()
    def nothing_is_a_server_error(self):
        for n in TENANTS:
            for path in ("/overview", "/inventory", "/openapi?scope=all", "/reports/security", "/policies", "/data-protection/classification"):
                r = self.t[n].get(path)
                assert r.status_code < 500, (path, r.status_code, r.text[:200])


TestSaaSStateful = SaaS.TestCase
TestSaaSStateful.settings = settings(max_examples=12, stateful_step_count=14, deadline=None, derandomize=False,
                                     suppress_health_check=list(HealthCheck), database=None)
