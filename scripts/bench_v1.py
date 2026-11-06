"""Microbenchmark of POST /v1/events (validation + storage + inventory + schemas + BOLA graph + drift), in process.

    python scripts/bench_v1.py [batches] [events_per_batch]

Uses the real FastAPI app through TestClient with a temporary SQLite database and a fake ClickHouse, so it measures the
application path, not network or PostgreSQL. Read the numbers as a regression guard and a floor, NOT as capacity planning.
"""
import json
import os
import pathlib
import statistics
import sys
import tempfile
import time
import uuid
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "control-plane"))
sys.path.insert(0, str(ROOT / "control-plane" / "tests"))


def main() -> None:
    batches = int(sys.argv[1]) if len(sys.argv) > 1 else 50
    per = int(sys.argv[2]) if len(sys.argv) > 2 else 200
    tmp = tempfile.mkdtemp(prefix="bench-v1-")
    os.environ.update({"DATABASE_URL": f"sqlite+pysqlite:///{pathlib.Path(tmp, 'b.db').as_posix()}", "API_KEY": "bench-platform",
                       "SAAS_SECRET_KEY": "b" * 40, "V1_AGENT_RATE_LIMIT": "0"})
    import httpx
    from fastapi.testclient import TestClient

    from app import clickhouse, db

    class Fake(httpx.BaseTransport):
        def handle_request(self, request):
            return httpx.Response(200, json={"data": []})

    clickhouse.set_clickhouse(clickhouse.ClickHouse(transport=Fake()))
    from app.main import app
    with TestClient(app) as c:
        h = {"X-API-Key": "bench-platform"}
        tok = c.post("/v1/admin/tenants", json={"id": "bench", "name": "Bench", "plan": "enterprise"}, headers=h).json()["admin_token"]
        key = c.post("/v1/tenants/bench/agents", json={"agent_id": "a1"}, headers={"Authorization": f"Bearer {tok}"}).json()["api_key"]
        base = datetime.now(timezone.utc) - timedelta(minutes=30)

        def make(n: int) -> bytes:
            evs = []
            for i in range(per):
                k = n * per + i
                evs.append({
                    "schema_version": "1.0", "event_id": str(uuid.uuid4()), "event_type": "http.transaction", "tenant_id": "bench", "agent_id": "a1",
                    "observed_at": (base + timedelta(milliseconds=k)).strftime("%Y-%m-%dT%H:%M:%S.") + f"{(k % 1000):03d}Z",
                    "direction": "inbound", "observation_mode": "passive", "service": {"name": "orders"},
                    "request": {"method": "GET", "route": f"/r{k % 40}/{{id}}", "query_keys": ["page"], "body_size": 0,
                                "object_refs": [{"segment": 2, "ref": f"{(k * 7919) % 5000:032x}"}]},
                    "response": {"status_code": 200 if k % 9 else 403, "body_size": 0},
                    "identity": {"principal_ref": f"{k % 300:032x}", "pseudonym_key_id": "k1"}, "security_metadata": {}})
            return json.dumps({"schema_version": "1.0", "batch_id": str(uuid.uuid4()), "tenant_id": "bench", "agent_id": "a1",
                               "sent_at": base.isoformat(), "events": evs}).encode()

        bodies = [make(n) for n in range(batches)]
        lat = []
        t0 = time.perf_counter()
        for b in bodies:
            s = time.perf_counter()
            r = c.post("/v1/events", content=b, headers={"Authorization": f"Bearer {key}"})
            if r.status_code != 202:
                raise SystemExit(f"unexpected {r.status_code}: {r.text}")
            lat.append((time.perf_counter() - s) * 1000)
        wall = time.perf_counter() - t0
        db.reset_engine()
    lat.sort()
    total = batches * per
    print(f"{total} events in {batches} batches of {per}: {total / wall:,.0f} events/s "
          f"| batch latency p50 {statistics.median(lat):.0f} ms, p95 {lat[int(len(lat) * 0.95) - 1]:.0f} ms, max {lat[-1]:.0f} ms")


if __name__ == "__main__":
    main()
