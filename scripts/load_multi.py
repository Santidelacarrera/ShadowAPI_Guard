"""Multi-replica load and consistency test against deploy/loadtest (3 control-plane replicas + PostgreSQL behind nginx).

    docker compose -f deploy/loadtest/docker-compose.yml up -d --build
    python scripts/load_multi.py [--batches=300] [--per=200] [--workers=24] [--url=http://127.0.0.1:18080]

What it checks (exit code 1 on any failure) — it is a CONSISTENCY test under concurrency first, a throughput measurement second:
  * every distinct event is counted exactly once in usage and inventory, although ~15% of batches are replayed concurrently
    (same batch_id) and ~10% of new batches re-send already stored event ids;
  * two tenants loaded at the same time never see each other's data;
  * the async queue is fully drained by the replicas' workers (SKIP LOCKED) and the result equals the expected totals;
  * requests really were spread over all replicas (X-Upstream header).
"""
import json
import random
import sys
import time
import uuid
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import httpx

rng = random.SystemRandom()      # load generator, not security: SystemRandom keeps static analysers quiet

opt = {a.split("=", 1)[0]: a.split("=", 1)[1] for a in sys.argv[1:] if a.startswith("--") and "=" in a}
URL = opt.get("--url", "http://127.0.0.1:18080")
BATCHES, PER, WORKERS = int(opt.get("--batches", 300)), int(opt.get("--per", 200)), int(opt.get("--workers", 24))
PLATFORM = {"X-API-Key": "load-platform-key"}
RUN = uuid.uuid4().hex[:6]
TENANTS = [f"load-a-{RUN}", f"load-b-{RUN}"]
ROUTES = ["/users/{id}", "/orders/{id}", "/orders/{id}/items", "/accounts/{id}/statements", "/search", "/health"]
fails: list[str] = []


def check(ok: bool, msg: str) -> None:
    print(("ok   " if ok else "FAIL ") + msg)
    if not ok:
        fails.append(msg)


def event(tenant: str, i: int, t0: datetime) -> dict:
    obj = f"{tenant}-o{i % 50}"
    ts = (t0 + timedelta(milliseconds=i)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    route = ROUTES[i % len(ROUTES)]
    return {"schema_version": "1.0", "event_id": str(uuid.uuid4()), "event_type": "http.transaction", "tenant_id": tenant, "agent_id": "agent-1",
            "observed_at": ts, "direction": "inbound", "source": "gateway", "observation_mode": "passive",
            "service": {"name": "orders", "environment": "production"},
            "request": {"method": ["GET", "POST", "PUT"][i % 3], "host": "api.internal", "route": route, "query_keys": [], "body_size": 0,
                        "object_refs": [{"segment": 2, "ref": f"{abs(hash(obj)) % 16**32:032x}"}] if "{id}" in route else []},
            "response": {"status_code": [200, 200, 404, 403][i % 4], "body_size": 0},
            "identity": {"principal_ref": f"{abs(hash(tenant + str(i % 7))) % 16**32:032x}", "pseudonym_key_id": "k1"},
            "security_metadata": {"sensitive_data_captured": False}}


def setup() -> dict:
    out = {}
    with httpx.Client(base_url=URL, timeout=30) as c:
        for t in TENANTS:
            r = c.post("/v1/admin/tenants", json={"id": t, "name": t, "plan": "enterprise"}, headers=PLATFORM)
            r.raise_for_status()
            admin = {"Authorization": "Bearer " + r.json()["admin_token"]}
            a = c.post(f"/v1/tenants/{t}/agents", json={"agent_id": "agent-1"}, headers=admin)
            a.raise_for_status()
            out[t] = {"admin": admin, "agent": {"Authorization": "Bearer " + a.json()["api_key"]}}
    return out


def main() -> None:
    creds = setup()
    t0 = datetime.now(timezone.utc) - timedelta(minutes=30)
    plan: list[tuple[str, str, list[dict]]] = []          # (tenant, batch_id, events)
    expected_events = {t: {} for t in TENANTS}             # tenant -> event_id -> (method, route)
    for n in range(BATCHES):
        t = TENANTS[n % 2]
        evs = [event(t, n * PER + i, t0) for i in range(PER)]
        if n > 5 and rng.random() < 0.10:               # re-send some events already stored by an earlier batch
            earlier = rng.choice([p for p in plan if p[0] == t])
            evs[: min(20, PER)] = [dict(e) for e in earlier[2][:20]]
        for e in evs:
            expected_events[t][e["event_id"]] = (e["request"]["method"], e["request"]["route"])
        plan.append((t, str(uuid.uuid4()), evs))
    jobs = list(plan) + [rng.choice(plan) for _ in range(int(BATCHES * 0.15))]     # replays share the batch_id
    rng.shuffle(jobs)
    upstreams: Counter = Counter()
    statuses: Counter = Counter()

    def send(job):
        t, bid, evs = job
        body = json.dumps({"schema_version": "1.0", "batch_id": bid, "tenant_id": t, "agent_id": "agent-1",
                           "sent_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"), "events": evs})
        h = {**creds[t]["agent"], "X-ShadowAPI-Tenant": t, "X-ShadowAPI-Agent": "agent-1", "X-ShadowAPI-Schema": "1.0",
             "X-ShadowAPI-Timestamp": str(int(time.time())), "Idempotency-Key": bid, "Content-Type": "application/json"}
        for attempt in range(4):
            r = client.post("/v1/events", content=body, headers=h)
            if r.status_code in (502, 503, 504):
                time.sleep(0.3 * (attempt + 1))
                continue
            break
        upstreams[r.headers.get("x-upstream", "?")] += 1
        statuses[r.status_code] += 1
        return r.status_code

    client = httpx.Client(base_url=URL, timeout=120, limits=httpx.Limits(max_connections=WORKERS * 2))
    start = time.perf_counter()
    with ThreadPoolExecutor(WORKERS) as ex:
        list(ex.map(send, jobs))
    ingest_s = time.perf_counter() - start
    distinct = sum(len(v) for v in expected_events.values())
    print(f"\n{len(jobs)} requests ({BATCHES} batches + {len(jobs) - BATCHES} concurrent replays), {distinct} distinct events, "
          f"ingest {ingest_s:.1f}s = {distinct / ingest_s:,.0f} distinct events/s through the load balancer\n")
    check(set(statuses) <= {200, 202}, f"all ingest responses are 200/202 ({dict(statuses)})")

    t1 = time.perf_counter()
    while time.perf_counter() - t1 < 600:
        m = client.get("/metrics", headers=PLATFORM).text
        pending = next((float(l.split()[-1]) for l in m.splitlines() if l.startswith("shadowapi_v1_analysis_pending")), None)
        if pending == 0:
            break
        time.sleep(1)
    drain_s = time.perf_counter() - t1
    check(pending == 0, f"async queue fully drained by the replicas' workers in {drain_s:.1f}s after ingest")

    for t in TENANTS:
        mine = expected_events[t]
        usage = client.get(f"/v1/tenants/{t}/usage", headers=creds[t]["admin"]).json()
        check(usage["events"] == len(mine), f"{t}: usage counts each distinct event once ({usage['events']} == {len(mine)})")
        inv = client.get(f"/v1/tenants/{t}/inventory", params={"include_noise": "true"}, headers=creds[t]["admin"]).json()["items"]
        got = Counter()
        for i in inv:
            got[(i["method"], i["route"])] += i["hits"]
        want = Counter(mine.values())
        check(got == want, f"{t}: inventory hits equal the distinct events per (method, route)")
        other = TENANTS[1 - TENANTS.index(t)]
        evs = client.get(f"/v1/tenants/{t}/events", params={"limit": 500}, headers=creds[t]["admin"]).json()["items"]
        ids = {e["event_id"] for e in evs}
        check(ids <= set(mine) and not (ids & set(expected_events[other])), f"{t}: stored events are only its own")
        check(client.get(f"/v1/tenants/{other}/usage", headers=creds[t]["admin"]).status_code in (401, 403), f"{t}: cannot read {other}")
    replicas = {u for u in upstreams if u != "?"}
    check(len(replicas) == 3, f"requests were served by all 3 replicas ({dict(upstreams)})")
    print("\nRESULT:", "FAILED" if fails else "all consistency checks passed")
    sys.exit(1 if fails else 0)


if __name__ == "__main__":
    main()
