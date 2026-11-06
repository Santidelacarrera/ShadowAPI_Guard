"""Helpers shared by the SaaS tests: build contract-v1 events/batches and provision tenants/agents through the real API."""
import hashlib
import json
import time
import uuid
from datetime import datetime, timedelta, timezone

PLATFORM = {"X-API-Key": "platform-key"}
SECRET_KEY = "k" * 40


def ref(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()[:32]


def stamp(offset_s: float = 0.0, base: datetime | None = None) -> str:
    t = (base or datetime.now(timezone.utc) - timedelta(minutes=5)) + timedelta(seconds=offset_s)
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def event(tenant: str, agent: str, *, method="GET", route="/users/{id}", status: int | None = 200, principal: str | None = None,
          objects: tuple[str, ...] = (), service="orders", t: float = 0.0, query: tuple[str, ...] = (), req_body: str | None = None,
          resp_body: str | None = None, bola: dict | None = None, mode="passive", base: datetime | None = None, eid: str | None = None) -> dict:
    e: dict = {
        "schema_version": "1.0", "event_id": eid or str(uuid.uuid4()), "event_type": "http.transaction", "tenant_id": tenant,
        "agent_id": agent, "observed_at": stamp(t, base), "direction": "inbound", "source": "gateway", "observation_mode": mode,
        "service": {"name": service, "environment": "production"},
        "request": {"method": method, "host": "api.internal", "route": route, "query_keys": list(query), "body_size": len(req_body or ""),
                    "object_refs": [{"segment": 2, "ref": ref(o)} for o in objects]},
        "security_metadata": {"sensitive_data_captured": bool(req_body or resp_body)},
    }
    if req_body is not None:
        e["request"]["body_sample"] = req_body
    if status is not None:
        e["response"] = {"status_code": status, "body_size": len(resp_body or "")}
        if resp_body is not None:
            e["response"]["body_sample"] = resp_body
    if principal:
        e["identity"] = {"principal_ref": ref("p:" + principal), "pseudonym_key_id": "k1"}
    if bola:
        e["security_metadata"]["bola"] = bola
    return e


def batch(tenant: str, agent: str, events: list[dict], batch_id: str | None = None) -> dict:
    return {"schema_version": "1.0", "batch_id": batch_id or str(uuid.uuid4()), "tenant_id": tenant, "agent_id": agent,
            "sent_at": stamp(0), "events": events}


class Tenant:
    """A provisioned tenant: admin/analyst/viewer/ci tokens and one agent credential, all created through the API."""

    def __init__(self, client, tenant_id: str, plan: str, agent_id: str = "agent-1"):
        self.client, self.id, self.agent_id = client, tenant_id, agent_id
        r = client.post("/v1/admin/tenants", json={"id": tenant_id, "name": tenant_id.title(), "plan": plan}, headers=PLATFORM)
        assert r.status_code == 201, r.text
        self.admin = {"Authorization": "Bearer " + r.json()["admin_token"]}
        self.tokens = {"admin": self.admin}
        for role in ("analyst", "viewer", "ci"):
            t = client.post(f"/v1/tenants/{tenant_id}/tokens", json={"role": role, "label": role}, headers=self.admin).json()["token"]
            self.tokens[role] = {"Authorization": "Bearer " + t}
        a = client.post(f"/v1/tenants/{tenant_id}/agents", json={"agent_id": agent_id}, headers=self.admin)
        assert a.status_code == 201, a.text
        self.agent_key = a.json()["api_key"]
        self.policy_key = a.json()["policy_key"]
        self.agent = {"Authorization": "Bearer " + self.agent_key}

    def send(self, events: list[dict], batch_id: str | None = None, headers: dict | None = None, agent: str | None = None):
        b = batch(self.id, agent or self.agent_id, events, batch_id)
        h = {**self.agent, "X-ShadowAPI-Tenant": self.id, "X-ShadowAPI-Agent": agent or self.agent_id, "X-ShadowAPI-Schema": "1.0",
             "X-ShadowAPI-Timestamp": str(int(time.time())), "Idempotency-Key": b["batch_id"], **(headers or {})}
        return self.client.post("/v1/events", content=json.dumps(b), headers={**h, "Content-Type": "application/json"})

    def get(self, path: str, role: str = "viewer", **kw):
        return self.client.get(f"/v1/tenants/{self.id}{path}", headers=self.tokens[role], **kw)

    def post(self, path: str, body=None, role: str = "admin", **kw):
        return self.client.post(f"/v1/tenants/{self.id}{path}", json=body, headers=self.tokens[role], **kw)


def dumps(o) -> str:
    return json.dumps(o)
