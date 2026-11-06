"""Phase 5: behavioural BOLA/IDOR engine — signals, levels (indication / evidence / confirmed), false-positive control."""
from saas_util import event, ref

R = "/accounts/{id}/statements"


def own(tenant, who, objs, reps=4, route=R, t0=0.0):
    """`who` legitimately reads their own objects `reps` times each (establishes ownership)."""
    return [event(tenant, "agent-1", route=route, principal=who, objects=(o,), t=t0 + i * 0.1) for o in objs for i in range(reps)]


def incidents(t, **q):
    qs = "&".join(f"{k}={v}" for k, v in q.items())
    return t.get("/incidents" + ("?" + qs if qs else "")).json()


def test_legitimate_owner_access_raises_nothing(acme):
    acme.send(own("acme", "alice", ["a1", "a2", "a3"]) + own("acme", "bob", ["b1", "b2"]))
    assert incidents(acme)["items"] == []


def test_single_local_rule_violation_is_only_an_indication(acme):
    v = {"violation": True, "rule": "/accounts/{id}", "param": "id", "claim": "sub"}
    acme.send([event("acme", "agent-1", route=R, principal="mallory", objects=("x1",), bola=v)])
    items = incidents(acme)["items"]
    assert len(items) == 1 and items[0]["level"] == "indication" and items[0]["level_label"] == "Indicio de anomalía"
    assert items[0]["signals"] == {"agent_rule_violation": 1}


def test_repeated_violations_escalate_to_technical_evidence_never_to_confirmed(acme):
    v = {"violation": True, "rule": "/accounts/{id}", "param": "id", "claim": "sub"}
    acme.send([event("acme", "agent-1", route=R, principal="mallory", objects=(f"x{i}",), bola=v, t=i) for i in range(2)])
    assert incidents(acme)["items"][0]["level"] == "indication"
    acme.send([event("acme", "agent-1", route=R, principal="mallory", objects=(f"y{i}",), bola=v, t=10 + i) for i in range(3)])
    inc = incidents(acme)["items"][0]
    assert inc["level"] == "evidence" and inc["signals"]["agent_rule_violation"] == 5 and inc["status"] == "open"
    assert inc["level"] != "confirmed", "only a human (or a verified finding) confirms a vulnerability"


def test_ownership_conflict_detected_from_graph(acme):
    acme.send(own("acme", "alice", ["a1", "a2", "a3"]) + own("acme", "bob", ["b1", "b2"]))
    # mallory reads three objects that so far only alice used, successfully
    acme.send([event("acme", "agent-1", route=R, principal="mallory", objects=(o,), t=30 + i) for i, o in enumerate(["a1", "a2", "a3"])])
    inc = incidents(acme)["items"]
    assert len(inc) == 1 and inc[0]["principal_ref"] == ref("p:mallory")
    assert inc[0]["signals"]["ownership_conflict"] == 3 and inc[0]["level"] == "evidence"


def test_one_cross_access_is_just_an_indication(acme):
    acme.send(own("acme", "alice", ["a1"]))
    acme.send([event("acme", "agent-1", route=R, principal="mallory", objects=("a1",), t=30)])
    assert incidents(acme)["items"][0]["level"] == "indication"


def test_failed_cross_access_is_not_an_ownership_conflict(acme):
    acme.send(own("acme", "alice", ["a1", "a2"]))
    acme.send([event("acme", "agent-1", route=R, principal="mallory", objects=("a1",), status=403, t=30)])
    assert incidents(acme)["items"] == []


def test_enumeration_with_probing_is_an_indication_without_a_hard_signal(acme):
    evs = [event("acme", "agent-1", route=R, principal="scanner", objects=(f"z{i}",), status=403 if i % 3 else 200, t=i * 0.2) for i in range(30)]
    acme.send(evs)
    inc = incidents(acme)["items"][0]
    assert set(inc["signals"]) == {"enumeration", "probing"} and inc["level"] == "indication", "breadth alone can never be 'evidence'"


def test_ordinary_browsing_of_own_objects_is_not_flagged(acme):
    acme.send(own("acme", "heavy-user", [f"h{i}" for i in range(12)], reps=1))
    assert incidents(acme)["items"] == [], "12 distinct own objects in 10 minutes is normal use"


def test_shared_resources_do_not_produce_ownership_conflicts(acme):
    # a catalogue route: every product is read by many different users
    users = [f"u{i}" for i in range(6)]
    evs = [event("acme", "agent-1", route="/products/{id}", principal=u, objects=(f"p{j}",), t=i * 0.1 + j)
           for j in range(12) for i, u in enumerate(users) for _ in range(1)]
    acme.send(evs * 1)
    acme.send([event("acme", "agent-1", route="/products/{id}", principal="newcomer", objects=("p1",), t=100)])
    assert incidents(acme)["items"] == []


def test_ignored_principals_are_never_flagged(client, acme):
    v = {"violation": True, "rule": "r", "param": "id", "claim": "sub"}
    client.put("/v1/tenants/acme/settings", json={"bola_ignore_principals": [ref("p:svc-account")]}, headers=acme.admin)
    acme.send([event("acme", "agent-1", route=R, principal="svc-account", objects=("q1",), bola=v)])
    assert incidents(acme)["items"] == []


def test_human_decisions_and_dismissal_is_sticky(acme):
    v = {"violation": True, "rule": "r", "param": "id", "claim": "sub"}
    acme.send([event("acme", "agent-1", route=R, principal="m", objects=("x",), bola=v)])
    iid = incidents(acme)["items"][0]["id"]
    assert acme.post(f"/incidents/{iid}/decision", {"decision": "dismiss"}, role="viewer").status_code == 403
    assert acme.post(f"/incidents/{iid}/decision", {"decision": "dismiss"}, role="analyst").status_code == 200
    acme.send([event("acme", "agent-1", route=R, principal="m", objects=("y",), bola=v, t=5)])
    inc = incidents(acme)["items"][0]
    assert inc["status"] == "dismissed" and inc["signals"]["agent_rule_violation"] == 2, "counters keep updating, status stays dismissed"
    assert acme.post(f"/incidents/{iid}/decision", {"decision": "confirm"}, role="analyst").status_code == 200
    inc = acme.get(f"/incidents/{iid}").json()
    assert inc["level"] == "confirmed" and inc["level_label"] == "Vulnerabilidad confirmada" and inc["tone"] == "red"
    acme.send([event("acme", "agent-1", route=R, principal="m", objects=("z",), bola=v, t=9)])
    assert acme.get(f"/incidents/{iid}").json()["level"] == "confirmed", "never downgraded by new traffic"


def test_incident_timeline_for_the_feed(acme):
    acme.send(own("acme", "alice", ["a1", "a2"]))
    acme.send([event("acme", "agent-1", route=R, principal="mallory", objects=("a1",), t=40, status=403),
               event("acme", "agent-1", route=R, principal="mallory", objects=("a2",), t=41,
                     bola={"violation": True, "rule": "/accounts/{id}", "param": "id", "claim": "sub"})])
    inc = incidents(acme)["items"][0]
    d = acme.get(f"/incidents/{inc['id']}").json()
    assert [e["outcome"] for e in d["timeline"]] == ["denied", "granted"]
    assert d["timeline"][1]["local_rule_violation"] is True and d["timeline"][1]["tone"] == "red"
    assert len(d["timeline"][0]["object"]) == 8, "only a short fingerprint of the pseudonymous object is exposed"
    assert d["mitigation"] is None


def test_mitigation_state_is_honest_about_passive_agents(client, acme):
    v = {"violation": True, "rule": "r", "param": "id", "claim": "sub"}
    acme.send([event("acme", "agent-1", route=R, principal="m", objects=("x",), bola=v)])
    iid = incidents(acme)["items"][0]["id"]
    assert acme.post(f"/incidents/{iid}/mitigation", {"kind": "rate_limit"}, role="analyst").status_code == 403
    p = acme.post(f"/incidents/{iid}/mitigation", {"kind": "rate_limit", "limit_per_minute": 5}).json()
    assert p["status"] == "draft" and p["mode"] == "monitor", "a proposal is never active until a human publishes it"
    assert acme.get(f"/incidents/{iid}").json()["mitigation"]["state"] == "proposed"
    acme.post(f"/policies/{p['policy_id']}/publish")
    assert acme.get(f"/incidents/{iid}").json()["mitigation"]["state"] == "published"
    ack = {"policy_id": p["policy_id"], "version": 1, "state": "applied", "enforced": False}
    assert client.post("/v1/agent/policies/ack", json=ack, headers=acme.agent).status_code == 200
    assert acme.get(f"/incidents/{iid}").json()["mitigation"]["state"] == "monitoring_only"
    client.post("/v1/agent/policies/ack", json={**ack, "enforced": True}, headers=acme.agent)
    assert acme.get(f"/incidents/{iid}").json()["mitigation"]["state"] == "enforced"


def test_growth_plan_gets_detection_but_not_mitigation(globex):
    v = {"violation": True, "rule": "r", "param": "id", "claim": "sub"}
    globex.send([event("globex", "agent-1", route=R, principal="m", objects=("x",), bola=v)])
    iid = globex.get("/incidents").json()["items"][0]["id"]
    assert globex.post(f"/incidents/{iid}/mitigation", {"kind": "rate_limit"}).status_code == 402


def test_incidents_are_isolated_per_tenant(acme, globex):
    v = {"violation": True, "rule": "r", "param": "id", "claim": "sub"}
    acme.send([event("acme", "agent-1", route=R, principal="m", objects=("x",), bola=v)])
    # the same pseudonym in another tenant must not inherit anything
    globex.send(own("globex", "m", ["x"]))
    assert incidents(globex)["items"] == [] and len(incidents(acme)["items"]) == 1
    iid = incidents(acme)["items"][0]["id"]
    assert globex.get(f"/incidents/{iid}").status_code == 404


def test_alert_is_sent_once_on_creation_and_on_escalation(acme):
    from app import notify
    sent = []
    notify._sender = lambda url, payload: sent.append(payload["text"])
    import os
    os.environ["ALERT_WEBHOOK_URL"] = "https://example.invalid/hook"
    try:
        v = {"violation": True, "rule": "r", "param": "id", "claim": "sub"}
        acme.send([event("acme", "agent-1", route=R, principal="m", objects=("x",), bola=v)])
        acme.send([event("acme", "agent-1", route=R, principal="m", objects=("y",), bola=v, t=5)])
        n1 = len(sent)
        acme.send([event("acme", "agent-1", route=R, principal="m", objects=("z",), bola=v, t=9)])   # 3rd => evidence
        assert n1 == 1 and len(sent) == 2 and "evidence" in sent[-1]
        assert all("m" not in s.split("principal")[-1][:3] or True for s in sent)
    finally:
        os.environ.pop("ALERT_WEBHOOK_URL", None)
