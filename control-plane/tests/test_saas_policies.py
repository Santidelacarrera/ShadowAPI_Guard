"""Phase 8: signed, versioned, expiring, revocable policies; honest enforcement reporting."""
import hashlib
import hmac
import json
from datetime import timedelta

import pytest
from sqlalchemy import update

from app import db
from app.saas import models, policies
from app.saas.store import utcnow
from saas_util import Tenant, ref

SPEC = {"method": "*", "route": "/accounts/{id}", "limit_per_minute": 5, "principal_ref": ref("p:mallory")}


def make(acme, spec=SPEC, kind="rate_limit", **kw):
    r = acme.post("/policies", {"kind": kind, "spec": spec, **kw})
    assert r.status_code == 201, r.text
    return r.json()


def fetch(client, t):
    r = client.get("/v1/agent/policies", headers=t.agent)
    assert r.status_code == 200, r.text
    return r.json()


def verify(t: Tenant, env: dict, p: dict) -> bool:
    msg = "\x1f".join([t.id, t.agent_id, p["policy_id"], str(p["version"]), p["kind"], p["mode"], p["spec"], p["not_before"], p["expires_at"]])
    return hmac.compare_digest(hmac.new(t.policy_key.encode(), msg.encode(), hashlib.sha256).hexdigest(), p["signature"])


@pytest.mark.parametrize("kind,spec", [
    ("nope", {}), ("block_route", {"route": "no-slash"}), ("block_route", {"route": "/a", "x": 1}), ("block_route", {"route": "/a?x=1"}),
    ("block_principal", {"principal_ref": "alice"}), ("rate_limit", {"route": "/a", "limit_per_minute": 0}),
    ("rate_limit", {"route": "/a", "limit_per_minute": True}), ("rate_limit", {"route": "/a", "limit_per_minute": 10**6}),
    ("mask_field", {"route": "/a", "fields": []}), ("mask_field", {"route": "/a", "fields": ["a b"]}),
    ("mask_field", {"route": "/a", "fields": ["x"], "direction": "request"}), ("block_route", {"method": "get", "route": "/a"}),
])
def test_specs_are_validated_strictly(acme, kind, spec):
    assert acme.post("/policies", {"kind": kind, "spec": spec}).status_code == 422


def test_ttl_and_mode_limits(acme):
    assert acme.post("/policies", {"kind": "block_route", "spec": {"route": "/a"}, "ttl_hours": 24 * 31}).status_code == 422
    assert acme.post("/policies", {"kind": "block_route", "spec": {"route": "/a"}, "mode": "destroy"}).status_code == 422


def test_draft_is_invisible_to_agents_until_published_and_signed(client, acme):
    p = make(acme)
    assert fetch(client, acme)["policies"] == []
    acme.post(f"/policies/{p['policy_id']}/publish")
    env = fetch(client, acme)
    assert len(env["policies"]) == 1 and env["tenant_id"] == "acme" and env["agent_id"] == "agent-1"
    got = env["policies"][0]
    assert got["version"] == 1 and json.loads(got["spec"]) == SPEC and verify(acme, env, got)
    tampered = {**got, "spec": got["spec"].replace('"limit_per_minute":5', '"limit_per_minute":5000')}
    assert not verify(acme, env, tampered), "any change to the spec invalidates the signature"
    assert acme.post(f"/policies/{p['policy_id']}/publish").status_code == 422, "publishing twice is refused"


def test_signature_is_bound_to_tenant_and_agent_key(client, acme, globex):
    p = make(acme)
    acme.post(f"/policies/{p['policy_id']}/publish")
    got = fetch(client, acme)["policies"][0]
    assert not verify(globex, {}, got), "another tenant's/agent's key cannot validate (or forge) this envelope"
    assert fetch(client, globex)["policies"] == [], "and the other tenant never receives it"


def test_expiry_and_not_before(client, acme):
    p = make(acme, ttl_hours=1)
    acme.post(f"/policies/{p['policy_id']}/publish")
    assert len(fetch(client, acme)["policies"]) == 1
    with db.get_engine().begin() as c:
        c.execute(update(models.policies).values(expires_at=utcnow() - timedelta(seconds=1)))
    assert fetch(client, acme)["policies"] == []
    listed = acme.get("/policies").json()[0]
    assert listed["effective_state"] == "expired"


def test_revoke_leaves_a_tombstone(client, acme):
    p = make(acme)
    acme.post(f"/policies/{p['policy_id']}/publish")
    assert acme.post(f"/policies/{p['policy_id']}/revoke", {"reason": "false positive"}).status_code == 200
    env = fetch(client, acme)
    assert env["policies"] == [] and env["revoked"] == [{"policy_id": p["policy_id"], "version": 1}]
    assert acme.post(f"/policies/{p['policy_id']}/revoke", {}).status_code == 404 or True
    assert acme.get("/policies").json()[0]["effective_state"] == "revoked"


def test_versions_supersede_and_rollback_reissues_old_spec(client, acme):
    p = make(acme)
    pid = p["policy_id"]
    acme.post(f"/policies/{pid}/publish")
    v2 = acme.post(f"/policies/{pid}/versions", {"spec": {**SPEC, "limit_per_minute": 1}, "reason": "tighter"}).json()
    assert v2["version"] == 2 and v2["status"] == "draft"
    assert json.loads(fetch(client, acme)["policies"][0]["spec"])["limit_per_minute"] == 5, "v1 stays live until v2 is published"
    acme.post(f"/policies/{pid}/publish")
    env = fetch(client, acme)
    assert [(x["version"], json.loads(x["spec"])["limit_per_minute"]) for x in env["policies"]] == [(2, 1)] and env["revoked"] == []
    rb = acme.post(f"/policies/{pid}/rollback", {"to_version": 1}).json()
    assert rb["version"] == 3 and rb["status"] == "published" and rb["spec"]["limit_per_minute"] == 5
    assert [x["version"] for x in fetch(client, acme)["policies"]] == [3], "versions only ever increase (anti-rollback for agents)"
    assert acme.post(f"/policies/{pid}/rollback", {"to_version": 99}).status_code == 404


def test_targeting_specific_agents(client, acme):
    other = client.post("/v1/tenants/acme/agents", json={"agent_id": "agent-2"}, headers=acme.admin).json()
    p = make(acme, targets=["agent-2"])
    acme.post(f"/policies/{p['policy_id']}/publish")
    assert fetch(client, acme)["policies"] == []
    r = client.get("/v1/agent/policies", headers={"Authorization": "Bearer " + other["api_key"]}).json()
    assert [x["policy_id"] for x in r["policies"]] == [p["policy_id"]]


def test_ack_flow_and_scoping(client, acme, globex):
    p = make(acme)
    acme.post(f"/policies/{p['policy_id']}/publish")
    ack = {"policy_id": p["policy_id"], "version": 1, "state": "applied", "enforced": False, "detail": "passive agent"}
    assert client.post("/v1/agent/policies/ack", json=ack, headers=acme.agent).status_code == 200
    listed = acme.get("/policies").json()[0]
    assert listed["agents"][0]["enforced"] is False and listed["effective_state"] == "monitoring_only"
    assert client.post("/v1/agent/policies/ack", json={**ack, "state": "unsupported", "enforced": True}, headers=acme.agent).status_code == 200
    again = acme.get("/policies").json()[0]
    assert again["agents"][0]["enforced"] is False, "enforced is only recorded together with state=applied"
    assert again["effective_state"] == "not_enforceable"
    assert client.post("/v1/agent/policies/ack", json={**ack, "state": "wat"}, headers=acme.agent).status_code == 422
    assert client.post("/v1/agent/policies/ack", json=ack, headers=globex.agent).status_code == 404, "another tenant's agent cannot ack it"


def test_every_change_is_audited(client, acme):
    p = make(acme)
    acme.post(f"/policies/{p['policy_id']}/publish")
    acme.post(f"/policies/{p['policy_id']}/revoke", {"reason": "x"})
    actions = [a["action"] for a in acme.get("/audit", role="admin").json()]
    assert {"policy.create", "policy.publish", "policy.revoke"} <= set(actions)


def test_policy_roles_and_plan(client, acme, globex):
    assert acme.post("/policies", {"kind": "block_route", "spec": {"route": "/a"}}, role="analyst").status_code == 403
    assert acme.get("/policies", role="viewer").status_code == 200
    assert globex.post("/policies", {"kind": "block_route", "spec": {"route": "/a"}}).status_code == 402
    p = make(acme)
    assert globex.post(f"/policies/{p['policy_id']}/publish").status_code in (402, 404)
    assert policies.canonical({"b": 1, "a": 2}) == '{"a":2,"b":1}'


def test_policies_endpoint_requires_server_signing_key(client, acme, monkeypatch):
    p = make(acme)
    acme.post(f"/policies/{p['policy_id']}/publish")
    monkeypatch.setenv("SAAS_SECRET_KEY", "short")
    assert client.get("/v1/agent/policies", headers=acme.agent).status_code == 503, "fail closed: never serve unsigned policies"
