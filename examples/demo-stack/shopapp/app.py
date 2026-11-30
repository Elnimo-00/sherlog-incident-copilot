"""A tiny three-service shop for trying sherlog against a real Prometheus + Loki.

Run as SERVICE=api-gateway|checkout|inventory. The gateway generates traffic; checkout
1.15.0 has a bug on the promo-code path. Exposes Prometheus metrics, pushes JSON logs to
Loki, records its own deploys with sherlog (as CI would), and accepts sherlog's approved
actions on POST /admin/action.
"""

import json
import os
import random
import resource
import threading
import time
import urllib.error
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE = os.environ["SERVICE"]
LOKI = os.environ.get("LOKI_URL", "http://loki:3100")
SHERLOG = os.environ.get("SHERLOG_URL", "http://sherlog:8765")
TOKEN = os.environ.get("SHERLOG_TOKEN", "")
BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)
state = {"version": os.environ.get("VERSION", "1.0.0")}
lock = threading.Lock()
requests = {}  # code -> count
hist = [0] * (len(BUCKETS) + 1)
hist_sum = [0.0]
logbuf = []


def log(level, msg, **fields):
    rec = {"level": level, "msg": msg, "version": state["version"], **fields}
    with lock:
        logbuf.append((time.time_ns(), json.dumps(rec)))


def ship_logs():
    while True:
        time.sleep(1)
        with lock:
            batch, logbuf[:] = list(logbuf), []
        if not batch:
            continue
        body = {"streams": [{"stream": {"service": SERVICE}, "values": [[str(t), l] for t, l in batch]}]}
        try:
            req = urllib.request.Request(f"{LOKI}/loki/api/v1/push", json.dumps(body).encode(),
                                         {"Content-Type": "application/json"})
            urllib.request.urlopen(req, timeout=5).read()
        except OSError:
            pass


def observe(code, seconds):
    with lock:
        requests[code] = requests.get(code, 0) + 1
        hist_sum[0] += seconds
        for i, b in enumerate(BUCKETS):
            if seconds <= b:
                hist[i] += 1
                break
        else:
            hist[-1] += 1


def call(host, path):
    with urllib.request.urlopen(f"http://{host}:8080{path}", timeout=3) as r:
        return r.status


def work():
    """One request's worth of business logic. Returns (status, error message or None)."""
    time.sleep(random.uniform(0.01, 0.04))
    if SERVICE == "inventory":
        if random.random() < 0.02:
            log("WARN", "slow query on stock_levels", duration_ms=random.randint(300, 600))
        return 200, None
    if SERVICE == "checkout":
        try:
            call("inventory", "/work")
        except OSError as e:
            return 502, f"inventory call failed: {e}"
        if state["version"] == "1.15.0" and random.random() < 0.45:
            return 500, "unhandled exception in apply_promo_code: KeyError: 'discount_tiers'"
        return 200, None
    return 200, None


def gateway_traffic():
    while True:
        time.sleep(0.05)
        t0, trace = time.time(), uuid.uuid4().hex[:16]
        target = "checkout" if random.random() < 0.4 else "inventory"
        try:
            call(target, "/work")
            code = 200
        except urllib.error.HTTPError as e:
            code = 502
            log("ERROR", f"upstream {target} returned {e.code}", trace_id=trace, route=f"/api/{target}")
        except OSError as e:
            code = 504
            log("ERROR", f"upstream {target} unreachable: {e}", trace_id=trace)
        observe(code, time.time() - t0)
        if random.random() < 0.002:  # always-present noise: a red herring
            log("ERROR", "statsd flush failed: connection refused", sink="statsd:8125")


def metrics_text():
    with lock:
        lines = ["# TYPE http_requests_total counter"]
        for code, n in sorted(requests.items()):
            lines.append(f'http_requests_total{{service="{SERVICE}",code="{code}"}} {n}')
        lines.append("# TYPE http_request_duration_seconds histogram")
        cum = 0
        for b, n in zip(BUCKETS, hist):
            cum += n
            lines.append(f'http_request_duration_seconds_bucket{{service="{SERVICE}",le="{b}"}} {cum}')
        cum += hist[-1]
        lines.append(f'http_request_duration_seconds_bucket{{service="{SERVICE}",le="+Inf"}} {cum}')
        lines.append(f'http_request_duration_seconds_count{{service="{SERVICE}"}} {cum}')
        lines.append(f'http_request_duration_seconds_sum{{service="{SERVICE}"}} {hist_sum[0]}')
    ru = resource.getrusage(resource.RUSAGE_SELF)
    lines.append(f'process_cpu_seconds_total{{service="{SERVICE}"}} {ru.ru_utime + ru.ru_stime}')
    lines.append(f'process_resident_memory_bytes{{service="{SERVICE}"}} {ru.ru_maxrss * 1024}')
    return "\n".join(lines) + "\n"


def set_version(new, author):
    old, state["version"] = state["version"], new
    log("INFO", f"starting {SERVICE} version {new}", previous=old)
    return old


def record_deploy(old, new):
    body = {"service": SERVICE, "type": "deploy", "summary": f"{SERVICE} {new}",
            "from_version": old, "to_version": new, "author": "ci"}
    req = urllib.request.Request(f"{SHERLOG}/webhook/change", json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "Authorization": f"Bearer {TOKEN}"})
    try:
        print(urllib.request.urlopen(req, timeout=5).read().decode(), flush=True)
    except OSError as e:
        print(f"could not record deploy with sherlog: {e}", flush=True)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _reply(self, code, body, ctype="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/metrics":
            self._reply(200, metrics_text(), "text/plain; version=0.0.4")
        elif self.path == "/work":
            t0 = time.time()
            code, err = work()
            observe(code, time.time() - t0)
            if err:
                log("ERROR", err, trace_id=uuid.uuid4().hex[:16], route="/work")
            self._reply(code, json.dumps({"ok": code == 200}))
        else:
            self._reply(404, "{}")

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/admin/deploy":  # what your CI does
            old = set_version(str(body["version"]), "ci")
            record_deploy(old, state["version"])
            self._reply(200, json.dumps({"from": old, "to": state["version"]}))
        elif self.path == "/admin/action":  # sherlog's webhook executor calls this
            if self.headers.get("Authorization") != f"Bearer {TOKEN}":
                self._reply(401, '{"error": "unauthorized"}')
                return
            action = body.get("action", {})
            if action.get("action") == "rollback_deploy" and action.get("service") == SERVICE:
                old = set_version(str(action["to_version"]), "sherlog")
                log("INFO", f"rolled back from {old} by sherlog run {body.get('run_id')}")
                self._reply(200, json.dumps({"ok": True, "now": state["version"]}))
            else:
                self._reply(422, json.dumps({"error": f"unsupported action {action.get('action')}"}))
        else:
            self._reply(404, "{}")


if __name__ == "__main__":
    threading.Thread(target=ship_logs, daemon=True).start()
    if SERVICE == "api-gateway":
        threading.Thread(target=gateway_traffic, daemon=True).start()
    log("INFO", f"starting {SERVICE} version {state['version']}")
    ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
