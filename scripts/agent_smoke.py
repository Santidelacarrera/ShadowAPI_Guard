"""Black-box smoke test of the compiled Go agent (detector/cmd/detector).

Starts the real binary against a fake control plane, sends events over HTTP, then sends
SIGTERM and checks the orderly shutdown (flush of pending events, final log line) and the
privacy/accounting guarantees. Linux only (needs SIGTERM semantics).

    python scripts/agent_smoke.py /path/to/detector-binary
"""
import json
import os
import signal
import subprocess  # nosec B404 - test tooling
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

received: list[dict] = []
headers_seen: list[dict] = []
fail_mode = {"down": False}


class ControlPlane(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if fail_mode["down"]:
            self.send_response(503)
            self.end_headers()
            return
        received.extend(json.loads(body))
        headers_seen.append({k.lower(): v for k, v in self.headers.items()})
        self.send_response(202)
        self.end_headers()

    def log_message(self, *a):  # silence
        pass


def post(url: str, payload) -> tuple[int, dict]:
    req = urllib.request.Request(url, json.dumps(payload).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:  # nosec B310 - fixed http://127.0.0.1 URLs
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def wait_for(cond, seconds=10.0):
    end = time.time() + seconds
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.05)
    return False


def check(ok: bool, msg: str):
    print(("PASS " if ok else "FAIL ") + msg)
    if not ok:
        sys.exit(1)


def http_ok(url: str) -> bool:
    try:
        return urllib.request.urlopen(url, timeout=2).status == 200  # nosec B310 - fixed local URL
    except OSError:
        return False


def spool_scenario(binary: str):
    """Outage longer than the retry budget -> events go to the disk spool (0600), survive a restart, are replayed."""
    import pathlib
    import tempfile
    spool_dir = pathlib.Path(tempfile.mkdtemp(prefix="spool-")) / "s"
    env = {**os.environ, "LISTEN_ADDR": "127.0.0.1:18081", "AGENT_TENANT_ID": "tenant-smoke", "AGENT_ID": "agent-smoke",
           "CONTROL_PLANE_URL": "http://127.0.0.1:18000", "API_KEY": "smoke-key", "AGENT_FLUSH_INTERVAL": "100ms",
           "AGENT_BACKOFF_BASE": "20ms", "AGENT_BACKOFF_MAX": "100ms", "AGENT_MAX_ATTEMPTS": "2", "AGENT_SPOOL_DIR": str(spool_dir),
           "AGENT_SPOOL_REPLAY_INTERVAL": "1s", "AGENT_PSEUDONYM_KEY": "6b" * 32}
    base = "http://127.0.0.1:18081"
    received.clear()
    fail_mode["down"] = True        # the fake SaaS answers 503 (reachable but failing): retries are quick
    cp = HTTPServer(("127.0.0.1", 18000), ControlPlane)
    threading.Thread(target=cp.serve_forever, daemon=True).start()
    p = subprocess.Popen([binary], env=env, stderr=subprocess.PIPE, text=True)  # nosec B603 - fixed argv, no untrusted input
    threading.Thread(target=lambda: [None for _ in p.stderr], daemon=True).start()
    try:
        check(wait_for(lambda: http_ok(base + "/healthz")), "spool: agent starts")
        code, _ = post(base + "/events", [{"method": "GET", "path": f"/users/{i}?token=SECRET{i}", "status": 200} for i in range(3)])
        check(code == 202, "spool: events accepted while the SaaS is down")
        check(wait_for(lambda: "shadowapi_agent_events_spooled_total 3" in urllib.request.urlopen(base + "/metrics").read().decode()),  # nosec B310
              "spool: undeliverable events are written to disk instead of being dropped")
        m = urllib.request.urlopen(base + "/metrics").read().decode()  # nosec B310 - fixed local URL
        check("shadowapi_agent_events_failed_total 0" in m and 'events_dropped_total{' not in m, "spool: nothing counted as lost")
        p.send_signal(signal.SIGTERM)
        check(p.wait(timeout=15) == 0, "spool: orderly shutdown")
    finally:
        if p.poll() is None:
            p.kill()
    files = list(spool_dir.glob("*.batch"))
    check(bool(files) and all(oct(f.stat().st_mode & 0o777) == "0o600" for f in files) and oct(spool_dir.stat().st_mode & 0o777) == "0o700",
          "spool: files are 0600 in a 0700 directory")
    content = "".join(f.read_text() for f in files)
    check("SECRET" not in content and "/users/{id}" in content, "spool: only privacy-filtered events reach the disk (no query values, templated routes)")

    fail_mode["down"] = False        # the SaaS is back and the agent was restarted
    p = subprocess.Popen([binary], env=env, stderr=subprocess.PIPE, text=True)  # nosec B603 - fixed argv, no untrusted input
    threading.Thread(target=lambda: [None for _ in p.stderr], daemon=True).start()
    try:
        check(wait_for(lambda: len(received) == 3, 20), "spool: after a restart the spooled events are replayed to the SaaS")
        check(wait_for(lambda: not list(spool_dir.glob("*.batch"))), "spool: acknowledged batches are removed from disk")
        m = urllib.request.urlopen(base + "/metrics").read().decode()  # nosec B310 - fixed local URL
        check("shadowapi_agent_events_replayed_total 3" in m, "spool: replay is counted")
    finally:
        p.send_signal(signal.SIGTERM)
        p.wait(timeout=15)
        cp.shutdown()
        cp.server_close()


def main(binary: str):
    cp = HTTPServer(("127.0.0.1", 18000), ControlPlane)
    threading.Thread(target=cp.serve_forever, daemon=True).start()
    env = {**os.environ, "LISTEN_ADDR": "127.0.0.1:18081", "AGENT_TENANT_ID": "tenant-smoke", "AGENT_ID": "agent-smoke",
           "CONTROL_PLANE_URL": "http://127.0.0.1:18000", "API_KEY": "smoke-key", "AGENT_FLUSH_INTERVAL": "100ms",
           "AGENT_SHUTDOWN_TIMEOUT": "5s", "AGENT_BACKOFF_BASE": "50ms", "AGENT_BACKOFF_MAX": "200ms", "AGENT_MAX_ATTEMPTS": "3",
           "AGENT_PSEUDONYM_KEY": "6b" * 32}
    p = subprocess.Popen([binary], env=env, stderr=subprocess.PIPE, text=True)  # nosec B603 - fixed argv, no untrusted input
    logs: list[str] = []
    threading.Thread(target=lambda: [logs.append(line) for line in p.stderr], daemon=True).start()
    try:
        check(wait_for(lambda: any("agent started" in line for line in logs)), "agent starts")
        base = "http://127.0.0.1:18081"
        code, res = post(base + "/events", [
            {"method": "GET", "path": "/users/42/orders?token=SECRET123", "status": 200,
             "authorization": "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.x"},
            {"method": "POST", "path": "/v2/beta/export", "status": 201, "req_body": '{"email":"x@y.cl"}'}])
        check(code == 202 and res["accepted"] == 2, f"intake accepts events {res}")
        check(wait_for(lambda: len(received) == 2), "events reach the control plane asynchronously")
        raw = json.dumps(received)
        check(not any(s in raw for s in ("SECRET123", "eyJ", "x@y.cl", "Bearer", "/users/42")), "no token, query value, body or raw id forwarded")
        first = next((e for e in received if e["path"] == "/users/{id}/orders"), None)  # workers deliver in any order
        check(first is not None and first["subject"] not in ("", "1"), "route templated, subject pseudonymised")
        check(headers_seen[0].get("x-api-key") == "smoke-key", "control plane credential sent")

        # outage: events are retried and counted, the intake keeps answering
        fail_mode["down"] = True
        code, _ = post(base + "/events", [{"method": "GET", "path": "/health"}])
        check(code == 202, "intake stays available while the SaaS is down")
        check(wait_for(lambda: "shadowapi_agent_events_failed_total 1" in urllib.request.urlopen(base + "/metrics").read().decode()),  # nosec B310 - fixed http://127.0.0.1 URLs
              "failed delivery after bounded retries is counted")
        metrics = urllib.request.urlopen(base + "/metrics").read().decode()  # nosec B310 - fixed http://127.0.0.1 URLs
        check("shadowapi_agent_send_retries_total 2" in metrics, "retries counted (3 attempts -> 2 retries)")

        # orderly shutdown flushes what is buffered
        fail_mode["down"] = False
        before = len(received)
        post(base + "/events", [{"method": "GET", "path": "/last-one"}])
        p.send_signal(signal.SIGTERM)
        check(p.wait(timeout=15) == 0, "exit code 0 on SIGTERM")
        check(len(received) == before + 1, "pending event flushed during shutdown")
        check(any("agent stopped" in line for line in logs), "final log line emitted")
        all_logs = "".join(logs)
        check("SECRET123" not in all_logs and "smoke-key" not in all_logs and "Bearer" not in all_logs, "logs contain no secrets")
    finally:
        if p.poll() is None:
            p.kill()
        cp.shutdown()
        cp.server_close()   # free the port: an unclosed listener would make later requests hang instead of failing fast

    spool_scenario(binary)

    # invalid configuration must refuse to start with exit code 2
    bad = subprocess.run([binary], env={**os.environ, "AGENT_TENANT_ID": "bad tenant"}, capture_output=True, text=True, timeout=10)  # nosec B603 - fixed argv, no untrusted input
    check(bad.returncode == 2 and "AGENT_TENANT_ID" in bad.stderr, "invalid configuration fails fast with exit code 2")
    print("SMOKE OK")


if __name__ == "__main__":
    main(sys.argv[1])
