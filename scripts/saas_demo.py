"""Whole-system run of the multi-tenant SaaS, with the REAL components and no Docker:

    synthetic traffic -> Go agent (normalise, pseudonymise, v1 contract) -> control plane (/v1/events)
        -> inventory · OpenAPI · BOLA graph · spec drift · classification · policies -> agent (/decide)

    python scripts/saas_demo.py --check      # run the scenario, assert everything, exit 0/1
    python scripts/saas_demo.py              # same, then keep the stack up for the dashboard (Ctrl-C to stop)

Needs Go and the control-plane Python dependencies. Everything is local (SQLite + a fake ClickHouse).
"""
import argparse
import base64
import json
import os
import pathlib
import secrets
import shutil
import subprocess  # nosec B404 - test tooling
import sys
import tempfile
import threading
import time

import httpx
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = pathlib.Path(__file__).resolve().parent.parent
CP_PORT, AGENT_PORT, CH_PORT = 18000, 18081, 18123
PROXY_INTAKE_PORT, PROXY_PORT, UPSTREAM_PORT = 18083, 18082, 18100
CP = f"http://127.0.0.1:{CP_PORT}"
AGENT = f"http://127.0.0.1:{AGENT_PORT}"
PLATFORM = secrets.token_urlsafe(24)
SAAS_KEY = secrets.token_urlsafe(48)
PSEUDO_KEY = secrets.token_hex(32)   # one key per tenant: every agent of a tenant must share it to produce comparable references

SPEC = {
    "openapi": "3.0.3", "info": {"title": "orders-api", "version": "2.4.0"},
    "paths": {
        "/users/{userId}": {"get": {"parameters": [{"name": "userId", "in": "path", "required": True, "schema": {"type": "string"}}],
                                    "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {
                                        "type": "object", "required": ["id", "name"],
                                        "properties": {"id": {"type": "integer"}, "name": {"type": "string"}}}}}}}}},
        "/orders/{orderId}": {"get": {"parameters": [{"name": "orderId", "in": "path", "required": True, "schema": {"type": "string"}},
                                                     {"name": "expand", "in": "query", "schema": {"type": "string"}}],
                                      "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {
                                          "type": "object", "required": ["id", "name"],
                                          "properties": {"id": {"type": "integer"}, "name": {"type": "string"}}}}}}}}},
        "/orders": {"post": {"requestBody": {"content": {"application/json": {"schema": {
            "type": "object", "required": ["item"], "properties": {"item": {"type": "string"}}}}}},
            "responses": {"201": {"description": "created"}}}},
        "/accounts/{accountId}": {"put": {"parameters": [{"name": "accountId", "in": "path", "required": True, "schema": {"type": "string"}}],
                                          "responses": {"200": {"description": "ok"}}}},
    },
}


class Upstream(BaseHTTPRequestHandler):
    """The protected service the enforcement proxy sits in front of. Records what actually reaches it."""
    seen: list[str] = []

    def do_GET(self):  # noqa: N802
        Upstream.seen.append(self.path)
        body = json.dumps({"id": 1, "name": "n", "internal_salary": 9500000, "personal_email": "person@example.com",
                           "items": [{"sku": "a", "cost": 3}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


def jwt(sub: str) -> str:
    e = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()    # noqa: E731
    return "Bearer " + e(b'{"alg":"none"}') + "." + e(json.dumps({"sub": sub}).encode()) + ".x"


def check(ok: bool, msg: str) -> None:
    print(("PASS " if ok else "FAIL ") + msg, flush=True)
    if not ok:
        raise SystemExit(1)


def wait_for(fn, what: str, timeout: float = 40.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            v = fn()
            if v:
                return v
        except (httpx.HTTPError, KeyError, IndexError):
            pass
        time.sleep(0.3)
    check(False, f"timeout waiting for {what}")


def spawn(cmd, env, cwd, log: pathlib.Path):
    f = open(log, "wb")
    return subprocess.Popen(cmd, env=env, cwd=cwd, stdout=f, stderr=subprocess.STDOUT)  # nosec B603 - fixed argv, no untrusted input


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--agent-bin", default="")
    args = ap.parse_args()
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="shadowapi-demo-"))
    procs: list[subprocess.Popen] = []
    try:
        agent_bin = args.agent_bin or str(tmp / ("detector.exe" if os.name == "nt" else "detector"))
        if not args.agent_bin:
            subprocess.run(["go", "build", "-o", agent_bin, "./cmd/detector"], cwd=ROOT / "detector", check=True)  # nosec B603, B607 - fixed argv; go is resolved from PATH on purpose
        base_env = {**os.environ, "PYTHONUNBUFFERED": "1"}
        procs.append(spawn([sys.executable, str(ROOT / "scripts" / "fake_clickhouse.py"), str(CH_PORT)], base_env, ROOT, tmp / "ch.log"))
        cp_env = {**base_env, "DATABASE_URL": f"sqlite+pysqlite:///{(tmp / 'saas.db').as_posix()}", "CLICKHOUSE_URL": f"http://127.0.0.1:{CH_PORT}",
                  "API_KEY": PLATFORM, "SAAS_SECRET_KEY": SAAS_KEY, "V1_AGENT_RATE_LIMIT": "0", "EVENTS_RATE_LIMIT": "0"}
        procs.append(spawn([sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(CP_PORT)],
                           cp_env, ROOT / "control-plane", tmp / "cp.log"))
        wait_for(lambda: httpx.get(CP + "/healthz").status_code == 200, "control plane")

        # ---- control plane: tenant, tokens, agent, contract -------------------------------------------------------------
        plat = {"X-API-Key": PLATFORM}
        t = httpx.post(CP + "/v1/admin/tenants", json={"id": "acme", "name": "Acme Fintech", "plan": "enterprise"}, headers=plat).json()
        admin = {"Authorization": "Bearer " + t["admin_token"]}
        viewer = httpx.post(CP + "/v1/tenants/acme/tokens", json={"role": "viewer", "label": "dashboard"}, headers=admin).json()["token"]
        a = httpx.post(CP + "/v1/tenants/acme/agents", json={"agent_id": "edge-eu-1"}, headers=admin).json()
        r = httpx.post(CP + "/v1/tenants/acme/contracts", headers=admin, json={"service": "orders-api", "version": "2.4.0",
                                                                                "source_ref": "demo-commit", "spec": SPEC})
        check(r.status_code == 201, "contract published by 'CI'")

        # ---- the real Go agent ---------------------------------------------------------------------------------------
        agent_env = {**base_env, "LISTEN_ADDR": f"127.0.0.1:{AGENT_PORT}", "AGENT_TENANT_ID": "acme", "AGENT_ID": "edge-eu-1",
                     "AGENT_SERVICE_NAME": "orders-api", "AGENT_ENVIRONMENT": "production", "AGENT_TRANSPORT": "v1",
                     "AGENT_SAAS_URL": CP, "AGENT_API_KEY": a["api_key"], "AGENT_ALLOW_INSECURE_TRANSPORT": "true",
                     "AGENT_PSEUDONYM_KEY": PSEUDO_KEY, "AGENT_CAPTURE_BODIES": "true", "AGENT_FLUSH_INTERVAL": "150ms",
                     "AGENT_POLICY_ENABLED": "true", "AGENT_POLICY_KEY": a["policy_key"], "AGENT_POLICY_INTERVAL": "2s",
                     "AGENT_QUERY_DUMMY": "", "AGENT_DIRECTION": "inbound"}
        procs.append(spawn([agent_bin], agent_env, ROOT, tmp / "agent.log"))
        wait_for(lambda: httpx.get(AGENT + "/healthz").status_code == 200, "agent")

        # ---- traffic (what a probe/gateway would send to the agent) -----------------------------------------------------
        ev: list[dict] = []

        def hit(method, path, sub=None, status=200, resp=None, req=None):
            e = {"method": method, "path": path, "status": status, "source": "gateway", "host": "orders.internal"}
            if sub:
                e["authorization"] = jwt(sub)
            if resp is not None:
                e["resp_body"] = json.dumps(resp)
            if req is not None:
                e["req_body"] = json.dumps(req)
            ev.append(e)

        for rep in range(5):                                                    # legitimate users reading their own data
            for u in range(1, 7):
                hit("GET", f"/users/{u}?expand=profile", sub=str(u), resp={"id": u, "name": f"user{u}"})
                hit("GET", f"/orders/{u}00?expand=items", sub=str(u), resp={"id": u * 100, "name": "order"})
        for _ in range(3):
            hit("GET", "/admin/debug", resp={"env": "prod"})                     # shadow API
        hit("GET", "/legacy/accounts/7", resp={"iban": "CL12 3456 7890 1234"})   # shadow API leaking financial data
        hit("POST", "/orders", status=201, req={"item": "book", "coupon": "SPRING", "email": "buyer@example.com"})
        for i in range(8):                                                       # contract drift: sensitive fields appear
            hit("GET", f"/orders/{i + 1}00", sub=str((i % 6) + 1), resp={"id": i, "name": "n", "internal_salary": 9500000,
                                                                       "personal_email": f"person{i}@example.com"})
        for u in (1, 2, 3, 4):                                                   # BOLA: user 99 reads other people's profiles
            hit("GET", f"/users/{u}", sub="99", resp={"id": u, "name": f"user{u}"})
        for i in range(40):                                                      # enumeration / probing by user 77
            hit("GET", f"/orders/{5000 + i}", sub="77", status=403 if i % 4 else 200, resp={"error": "forbidden"} if i % 4 else {"id": i, "name": "x"})
        hit("PUT", "/accounts/12", sub="3", resp={"ok": True})                   # undeclared in practice? declared PUT: conforming

        for i in range(0, len(ev), 100):
            r = httpx.post(AGENT + "/events", json=ev[i:i + 100])
            check(r.status_code == 202, f"agent accepted events {i}-{i + 100}")

        ov = wait_for(lambda: (lambda o: o if o["events"]["stored"] >= len(ev) else None)(
            httpx.get(f"{CP}/v1/tenants/acme/overview", headers=admin).json()), "events to reach the SaaS", 40)
        check(ov["events"]["stored"] == len(ev), f"all {len(ev)} events reached the SaaS through the agent")

        # ---- assertions on every phase ---------------------------------------------------------------------------------
        inv = httpx.get(f"{CP}/v1/tenants/acme/inventory", headers=admin).json()
        shadow = {i["route"] for i in inv["items"] if i["classification"] == "shadow"}
        check({"/admin/debug", "/legacy/accounts/{id}"} <= shadow, f"[ph3] shadow APIs discovered {sorted(shadow)}")
        check(all(i["ui"]["method_badge"] for i in inv["items"]), "[ph10] inventory rows carry UI badge hints")

        spec = httpx.get(f"{CP}/v1/tenants/acme/openapi?scope=shadow", headers=admin).json()
        check("/admin/debug" in spec["paths"], "[ph4] OpenAPI reconstructed for the shadow endpoint")

        inc = httpx.get(f"{CP}/v1/tenants/acme/incidents", headers=admin).json()
        mallory = [i for i in inc["items"] if i["route"] == "/users/{id}" and "agent_rule_violation" in i["signals"]]
        check(bool(mallory) and mallory[0]["level"] == "evidence", f"[ph5] BOLA technical evidence for the cross-user reader {mallory[0]['signals'] if mallory else ''}")
        check(mallory[0]["level"] != "confirmed", "[ph5] the engine never auto-confirms a vulnerability")
        scan = [i for i in inc["items"] if "enumeration" in i["signals"] or "probing" in i["signals"]]
        check(bool(scan) and scan[0]["level"] == "indication", "[ph5] enumeration/probing is an indication only")

        d = httpx.get(f"{CP}/v1/tenants/acme/drift", headers=admin).json()
        crit = [f for f in d["items"] if f["kind"] == "unexpected_sensitive_data"]
        fields = {f["field"] for f in crit}
        check({"internal_salary", "personal_email"} <= fields and all(f["severity"] in ("critical", "high") for f in crit),
              f"[ph6] spec drift flags leaked fields {sorted(fields)}")
        check(any(f["kind"] == "new_endpoint" and f["route"] == "/admin/debug" for f in d["items"]), "[ph6] new endpoint reported as drift")
        check(any(f["kind"] == "new_request_field" and f["field"] == "coupon" for f in d["items"]), "[ph6] extra request field reported")
        diff = httpx.get(f"{CP}/v1/tenants/acme/drift/{crit[0]['id']}/diff", headers=admin).json()
        check(any(r["status"] == "extra" and r["sensitive"] for r in diff["rows"]), "[ph10] diff view marks the leaked field")

        cls = httpx.get(f"{CP}/v1/tenants/acme/data-protection/classification", headers=admin).json()
        cats = {f["category"] for e in cls["endpoints"] for f in e["fields"]}
        check({"financial", "email"} <= cats, f"[ph7] sensitive data classified {sorted(cats)}")

        stored = json.dumps(httpx.get(f"{CP}/v1/tenants/acme/events?limit=500", headers=admin).json())
        check("Bearer" not in stored and "authorization" not in stored.lower() and "person0@example.com" not in stored and "buyer@example.com" not in stored,
              "[ph7] no credential, e-mail or token reached the SaaS")
        check('"/users/1"' not in stored and "/users/{id}" in stored, "[ph7] only templated routes are stored (no raw object ids)")

        # ---- policies: virtual patch proposal -> publish -> agent verifies -> honest acknowledgement -------------------------
        m = httpx.post(f"{CP}/v1/tenants/acme/incidents/{mallory[0]['id']}/mitigation", json={"kind": "block_principal", "mode": "enforce"}, headers=admin)
        check(m.status_code == 201 and m.json()["status"] == "draft", "[ph8] mitigation proposed as a draft")
        pid = m.json()["policy_id"]
        check(httpx.post(f"{CP}/v1/tenants/acme/policies/{pid}/publish", headers=admin).status_code == 200, "[ph8] policy published by a human")
        inc2 = wait_for(lambda: (lambda x: x if x["mitigation"] and x["mitigation"]["state"] == "monitoring_only" else None)(
            httpx.get(f"{CP}/v1/tenants/acme/incidents/{mallory[0]['id']}", headers=admin).json()), "agent acknowledgement", 30)
        check(inc2["mitigation"]["agents"][0]["enforced"] is False, "[ph8] passive agent honestly reports enforced=false (state: monitoring_only)")
        dec = httpx.post(AGENT + "/decide", json={"method": "GET", "path": "/users/5", "subject": "99"}).json()
        check(dec["action"] == "monitor" and dec["enforced"] is False and dec["policy_id"] == pid, f"[ph8] agent /decide: advisory match, not a block {dec}")
        dec2 = httpx.post(AGENT + "/decide", json={"method": "GET", "path": "/users/5", "subject": "1"}).json()
        check(dec2["action"] == "allow", "[ph8] other principals are allowed")
        httpx.post(f"{CP}/v1/tenants/acme/policies/{pid}/revoke", json={"reason": "demo done"}, headers=admin)
        wait_for(lambda: httpx.post(AGENT + "/decide", json={"method": "GET", "path": "/users/5", "subject": "99"}).json()["action"] == "allow",
                 "revocation to reach the agent", 30)
        check(True, "[ph8] revocation propagated to the agent")

        # ---- REAL enforcement: a second agent runs as an inline proxy in front of a service ------------------------------
        up = ThreadingHTTPServer(("127.0.0.1", UPSTREAM_PORT), Upstream)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        a2 = httpx.post(CP + "/v1/tenants/acme/agents", json={"agent_id": "edge-proxy-1"}, headers=admin).json()
        px_env = {**agent_env, "LISTEN_ADDR": f"127.0.0.1:{PROXY_INTAKE_PORT}", "AGENT_ID": "edge-proxy-1", "AGENT_API_KEY": a2["api_key"],
                  "AGENT_POLICY_KEY": a2["policy_key"], "AGENT_MODE": "proxy", "AGENT_ENFORCEMENT": "true",
                  "AGENT_PROXY_LISTEN": f"127.0.0.1:{PROXY_PORT}", "AGENT_PROXY_UPSTREAM": f"http://127.0.0.1:{UPSTREAM_PORT}"}
        procs.append(spawn([agent_bin], px_env, ROOT, tmp / "agent-proxy.log"))
        PX = f"http://127.0.0.1:{PROXY_PORT}"
        wait_for(lambda: httpx.get(f"http://127.0.0.1:{PROXY_INTAKE_PORT}/healthz").status_code == 200, "proxy agent")
        r = httpx.get(PX + "/orders/100", headers={"Authorization": jwt("99")})
        check(r.status_code == 200 and r.json()["internal_salary"] == 9500000, "[ph8] before any policy the proxy forwards the real response")

        mallory_ref = mallory[0]["principal_ref"]
        block = httpx.post(f"{CP}/v1/tenants/acme/policies", headers=admin, json={
            "kind": "block_principal", "mode": "enforce", "targets": ["edge-proxy-1"], "reason": "demo: virtual patch",
            "spec": {"principal_ref": mallory_ref, "route": "/users/{id}"}}).json()
        mask = httpx.post(f"{CP}/v1/tenants/acme/data-protection/masking-proposal", headers=admin,
                          json={"route": "/orders/{id}", "method": "GET", "mode": "enforce"})
        check(mask.status_code == 201 and "internal_salary" in mask.json()["spec"]["fields"], "[ph7] masking policy proposed from the classification")
        mask_pol = mask.json()
        httpx.post(f"{CP}/v1/tenants/acme/policies/{mask_pol['policy_id']}/publish", headers=admin)
        httpx.post(f"{CP}/v1/tenants/acme/policies/{block['policy_id']}/publish", headers=admin)

        def enforced_states():
            pols = {p["policy_id"]: p for p in httpx.get(f"{CP}/v1/tenants/acme/policies", headers=admin).json() if p["status"] == "published"}
            ok = all(pols.get(i, {}).get("effective_state") == "enforced" for i in (block["policy_id"], mask_pol["policy_id"]))
            return pols if ok else None

        pols = wait_for(enforced_states, "the inline agent to confirm enforcement", 40)
        check(all(a["enforced"] for a in pols[block["policy_id"]]["agents"]), "[ph8] the SaaS reports 'enforced' only because an inline agent confirmed it")
        Upstream.seen.clear()
        r = httpx.get(PX + "/users/5", headers={"Authorization": jwt("99")})
        check(r.status_code == 403 and not Upstream.seen, "[ph8] REAL BLOCK: the attacker gets 403 and the service never sees the request")
        r = httpx.get(PX + "/users/5", headers={"Authorization": jwt("1")})
        check(r.status_code == 200 and Upstream.seen == ["/users/5"], "[ph8] legitimate users still reach the service")
        r = httpx.get(PX + "/orders/100", headers={"Authorization": jwt("1")})
        body = r.json()
        check(r.status_code == 200 and body["internal_salary"] == "[MASKED]" and body["personal_email"] == "[MASKED]" and body["items"][0]["sku"] == "a",
              f"[ph7] REAL MASKING: leaked fields never reach the client ({sorted(k for k, v in body.items() if v == '[MASKED]')})")
        inc3 = httpx.get(f"{CP}/v1/tenants/acme/incidents", headers=admin).json()["items"]
        check(any(i["id"] == mallory[0]["id"] for i in inc3), "[ph5] the incident feed still tracks the principal")
        wait_for(lambda: httpx.get(f"{CP}/v1/tenants/acme/events?limit=500", headers=admin).json() and any(
            e["event"].get("source") == "agent-proxy" and e["status"] == 403 for e in httpx.get(f"{CP}/v1/tenants/acme/events?limit=500", headers=admin).json()["items"]),
            "blocked requests to be observed", 30)
        check(True, "[ph8] refused requests are observed too (status 403, source agent-proxy)")
        httpx.post(f"{CP}/v1/tenants/acme/policies/{block['policy_id']}/revoke", json={"reason": "demo done"}, headers=admin)
        wait_for(lambda: httpx.get(PX + "/users/5", headers={"Authorization": jwt("99")}).status_code == 200, "revocation at the proxy", 30)
        check(True, "[ph8] revocation lifts the block")
        up.shutdown()

        metrics = httpx.get(AGENT + "/metrics").text
        check("shadowapi_agent_events_sent_total" in metrics and "shadowapi_agent_policies_active 0" in metrics, "[ph11] agent metrics expose delivery and policy state")
        report = httpx.get(f"{CP}/v1/tenants/acme/reports/security", headers=admin).json()
        check(report["posture"]["score"] < 100, f"[ph10] CISO report computed (posture {report['posture']['score']})")

        print("\nSAAS DEMO OK")
        print(f"control plane : {CP}   agent : {AGENT}")
        print(f"tenant        : acme   viewer token (dashboard): {viewer}")
        if args.check:
            return
        print("stack is running; Ctrl-C to stop. Dashboard: cd dashboard && npm run dev  (API proxied to the control plane)")
        (tmp / "session.json").write_text(json.dumps({"tenant": "acme", "viewer_token": viewer, "admin_token": t["admin_token"], "control_plane": CP}))
        print("session file  :", tmp / "session.json")
        while True:
            time.sleep(3600)
    finally:
        for p in reversed(procs):
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
        if args.check:
            shutil.rmtree(tmp, ignore_errors=True)
        else:
            print("logs kept in", tmp)


if __name__ == "__main__":
    main()
