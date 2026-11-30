"""Live mode end to end against fake Prometheus / Loki / deploy-webhook HTTP servers:
alert -> snapshot -> investigation -> webhook rollback -> verify from fresh metrics."""

from __future__ import annotations

import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from sherlog.config import SherlogConfig, load_config
from sherlog.connectors import loki as loki_mod
from sherlog.connectors.changes import append_change, read_changes
from sherlog.connectors.loki import fetch_logs, parse_line
from sherlog.connectors.prometheus import Prometheus
from sherlog.live import normalize_alertmanager, normalize_generic
from sherlog.llm.offline import OfflineProvider
from sherlog.web.server import make_handler
from sherlog.workflow.runner import start_live_run

NOW = time.time()
BREAK = NOW - 600  # checkout 1.15.0 ships 10 minutes ago


class World:
    def __init__(self) -> None:
        self.rolled_back = False
        self.actions: list[dict[str, Any]] = []

    def broken(self, t: float, svc: str) -> bool:
        return t >= BREAK and not self.rolled_back and svc in ("checkout", "api-gateway")

    def metric(self, query: str, t: float) -> float:
        svc = re.search(r'service="([^"]+)"', query)
        s = svc.group(1) if svc else "?"
        bad = self.broken(t, s)
        if "code=~" in query:
            return (0.25 if s == "api-gateway" else 0.45) if bad else 0.001
        if "histogram_quantile" in query:
            return 140.0 if bad else 95.0
        if "process_cpu" in query:
            return 3.0
        if "resident" in query:
            return 28.0
        return 12.0

    def log_lines(self, svc: str, start_ns: int, end_ns: int) -> list[tuple[int, str]]:
        out = []
        t = (start_ns // 5_000_000_000 + 1) * 5_000_000_000
        while t < end_ns:
            sec = t / 1e9
            out.append(
                (t, json.dumps({"level": "INFO", "msg": "handled request", "route": "/work"}))
            )
            if self.broken(sec, svc):
                msg = (
                    "unhandled exception in apply_promo_code: KeyError: 'discount_tiers'"
                    if svc == "checkout"
                    else "upstream checkout returned 500"
                )
                out.append((t + 1, json.dumps({"level": "ERROR", "msg": msg, "trace_id": "ab12"})))
            if svc == "api-gateway" and int(sec) % 300 < 5:
                out.append((t + 2, "ERROR statsd flush failed: connection refused"))  # plain text
            t += 5_000_000_000
        return out


def _serve(handler: type[BaseHTTPRequestHandler]) -> Iterator[str]:
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


@pytest.fixture
def world() -> World:
    return World()


@pytest.fixture
def backend(world: World) -> Iterator[str]:
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            pass

        def _json(self, code: int, obj: Any) -> None:
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            u = urllib.parse.urlparse(self.path)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            if u.path == "/api/v1/query":
                self._json(200, {"status": "success", "data": {"result": []}})
            elif u.path == "/api/v1/query_range":
                start, end, step = float(q["start"]), float(q["end"]), float(q["step"])
                vals, t = [], start
                while t <= end:
                    vals.append([t, str(world.metric(q["query"], t))])
                    t += step
                res = [{"metric": {}, "values": vals}]
                self._json(
                    200, {"status": "success", "data": {"resultType": "matrix", "result": res}}
                )
            elif u.path == "/loki/api/v1/query_range":
                svc = re.search(r'service="([^"]+)"', q["query"])
                lines = world.log_lines(
                    svc.group(1) if svc else "?", int(q["start"]), int(q["end"])
                )
                lines = lines[: int(q["limit"])]
                streams = [
                    {"stream": {"service": "x"}, "values": [[str(t), ln] for t, ln in lines]}
                ]
                self._json(200, {"status": "success", "data": {"result": streams}})
            else:
                self._json(404, {})

        def do_POST(self) -> None:  # the deploy webhook sherlog's executor calls
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if self.headers.get("Authorization") != "Bearer deploy-secret":
                self._json(401, {})
                return
            world.actions.append(body["action"])
            if body["action"]["action"] == "rollback_deploy":
                world.rolled_back = True
            self._json(200, {"ok": True})

    yield from _serve(H)


def _cfg(tmp_path: Path, url: str, executor: dict[str, Any] | None = None) -> SherlogConfig:
    text = f"""
platform: test-shop
services:
  api-gateway: {{user_facing: true, depends_on: [checkout, inventory], slo: {{error_rate: 0.01, latency_p99_ms: 800}}}}
  checkout: {{revenue_critical: true, depends_on: [inventory], slo: {{error_rate: 0.01}}}}
  inventory: {{slo: {{error_rate: 0.01}}}}
prometheus: {{url: "{url}"}}
loki: {{url: "{url}"}}
changes_file: changes.jsonl
runs_dir: runs
executor: {json.dumps(executor or {"type": "webhook", "url": url + "/deploy/$service", "headers": {"Authorization": "Bearer ${DEPLOY_TOKEN}"}})}
verify: {{wait_seconds: 0, window_seconds: 120}}
investigation: {{lookback_minutes: 30}}
"""
    p = tmp_path / "sherlog.yaml"
    p.write_text(text)
    return load_config(p)


def _alert() -> dict[str, Any]:
    payload = {
        "status": "firing",
        "alerts": [
            {
                "status": "firing",
                "labels": {"alertname": "HighErrorRate", "service": "api-gateway"},
                "annotations": {"summary": "5xx above 5%", "sherlog_threshold": "0.05"},
                "startsAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(BREAK + 90)),
                "fingerprint": "f00dfeed",
            },
            {"status": "resolved", "labels": {"alertname": "Old", "service": "checkout"}},
        ],
    }
    return payload


def test_alertmanager_payload_normalizes(tmp_path: Path, backend: str) -> None:
    alerts = normalize_alertmanager(_alert(), _cfg(tmp_path, backend))
    assert len(alerts) == 1  # resolved alerts are ignored
    a = alerts[0]
    assert (a["service"], a["metric"], a["op"], a["threshold"]) == (
        "api-gateway",
        "error_rate",
        ">",
        0.05,
    )
    assert a["fingerprint"] == "f00dfeed"
    with pytest.raises(ValueError):
        normalize_generic({"name": "x", "service": "y"})


def test_env_expansion_and_metric_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PROM", "http://prom:9090")
    p = tmp_path / "s.yaml"
    p.write_text(
        "services:\n  db: {kind: stateful, metrics: {error_rate: null, cpu_pct: 'up{x=\"$service\"}'}}\n"
        "prometheus: {url: '${PROM}'}\n"
    )
    cfg = load_config(p)
    assert cfg.prometheus.url == "http://prom:9090"
    q = cfg.metric_queries("db")
    assert "error_rate" not in q and q["cpu_pct"] == 'up{x="db"}'
    p.write_text("services:\n  a: {depends_on: [ghost]}\nprometheus: {url: 'http://p'}\n")
    with pytest.raises(ValueError, match="unknown service"):
        load_config(p)


def test_prometheus_grid_and_loki_paging(
    tmp_path: Path, backend: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    prom = Prometheus(backend, step=10)
    vals = prom.range('x{service="checkout",code=~"5.."}', NOW - 300, NOW)
    assert vals is not None and len(vals) == 30
    monkeypatch.setattr(loki_mod, "PAGE", 50)  # force several pages
    logs = fetch_logs(_cfg(tmp_path, backend), NOW - 900, NOW)
    gw = [r for r in logs if r["service"] == "api-gateway"]
    assert len(gw) > 150 and len({r["ts"] for r in gw}) > 150  # paged, not repeated
    assert any(r["level"] == "ERROR" and "statsd" in r["msg"] for r in gw)  # plain text parsed


def test_parse_line_json_and_plain() -> None:
    r = parse_line(
        "svc", 1_700_000_000_000_000_000, '{"lvl":"warning","message":"m","traceId":"t","k":1}', {}
    )
    assert (r["level"], r["msg"], r["trace_id"], r["fields"]) == ("WARN", "m", "t", {"k": 1})
    assert parse_line("svc", 0, "boom FATAL thing", {})["level"] == "ERROR"


def test_change_log_validation(tmp_path: Path) -> None:
    f = tmp_path / "c.jsonl"
    c = append_change(
        f, {"service": "checkout", "type": "deploy", "from_version": "1", "to_version": "2"}
    )
    assert c["id"] == "CHG-1" and c["details"]["from_version"] == "1"
    with pytest.raises(ValueError, match="from_version"):
        append_change(f, {"service": "checkout", "type": "deploy"})
    with pytest.raises(ValueError, match="unknown service"):
        append_change(f, {"service": "nope", "type": "ops"}, {"checkout"})
    assert len(read_changes(f, 0, time.time() + 10)) == 1


def test_live_run_end_to_end(
    tmp_path: Path, backend: str, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DEPLOY_TOKEN", "deploy-secret")
    cfg = _cfg(tmp_path, backend)
    append_change(
        cfg.resolve(cfg.changes_file),
        {
            "service": "inventory",
            "type": "deploy",
            "summary": "inventory 2.7.2",
            "from_version": "2.7.1",
            "to_version": "2.7.2",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(BREAK - 240)),
        },
    )  # red herring
    append_change(
        cfg.resolve(cfg.changes_file),
        {
            "service": "checkout",
            "type": "deploy",
            "summary": "checkout 1.15.0 promo codes v2",
            "from_version": "1.14.2",
            "to_version": "1.15.0",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(BREAK - 30)),
        },
    )
    alert = normalize_alertmanager(_alert(), cfg)[0]
    r = start_live_run(alert, cfg, auto_approve=True, provider_obj=OfflineProvider(), end=NOW)
    s = r.state
    assert r.status == "resolved", [e.message for e in s.events]
    assert s.diagnosis and (s.diagnosis.category, s.diagnosis.service) == ("bad_deploy", "checkout")
    assert s.diagnosis.culprit_change_id == "CHG-2"
    assert world.actions == [
        {"action": "rollback_deploy", "service": "checkout", "to_version": "1.14.2"}
    ]
    assert s.verification and s.verification.recovered
    assert (r.run_path / "snapshot" / "logs.jsonl").exists()
    assert list((r.run_path / "verify").glob("post_metrics_*.json"))


def test_live_run_paused_then_rejected_never_calls_webhook(
    tmp_path: Path, backend: str, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sherlog.workflow.runner import resume_run

    monkeypatch.setenv("DEPLOY_TOKEN", "deploy-secret")
    cfg = _cfg(tmp_path, backend)
    append_change(
        cfg.resolve(cfg.changes_file),
        {
            "service": "checkout",
            "type": "deploy",
            "from_version": "1.14.2",
            "to_version": "1.15.0",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(BREAK - 30)),
        },
    )
    alert = normalize_alertmanager(_alert(), cfg)[0]
    r = start_live_run(alert, cfg, provider_obj=OfflineProvider(), end=NOW)
    assert r.status == "paused" and world.actions == []
    r2 = resume_run(
        r.run_id,
        "reject",
        note="not now",
        root=cfg.resolve(cfg.runs_dir),
        provider_obj=OfflineProvider(),
    )
    assert r2.status == "escalated" and world.actions == []


def test_failed_webhook_escalates(
    tmp_path: Path, backend: str, world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("DEPLOY_TOKEN", "wrong")  # deploy endpoint answers 401
    cfg = _cfg(tmp_path, backend)
    append_change(
        cfg.resolve(cfg.changes_file),
        {
            "service": "checkout",
            "type": "deploy",
            "from_version": "1.14.2",
            "to_version": "1.15.0",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(BREAK - 30)),
        },
    )
    alert = normalize_alertmanager(_alert(), cfg)[0]
    r = start_live_run(alert, cfg, auto_approve=True, provider_obj=OfflineProvider(), end=NOW)
    assert r.status == "escalated"
    assert r.state.error and "HTTP 401" in r.state.error


# ------------------------------------------------------------------ server
class FakeWorker:
    def __init__(self) -> None:
        self.jobs: list[str] = []
        self.in_flight: set[str] = set()

    def submit(self, key: str, job: Any) -> bool:
        if key in self.jobs:
            return False
        self.jobs.append(key)
        return True


def _req(url: str, data: Any = None, headers: dict[str, str] | None = None) -> tuple[int, str]:
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(
        url, data=body, headers=headers or {}, method="POST" if body else "GET"
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def test_server_webhooks_need_token_and_dedupe(tmp_path: Path, backend: str) -> None:
    cfg = _cfg(tmp_path, backend)
    worker = FakeWorker()
    handler = make_handler(tmp_path / "runs", "csrf", None, cfg, "t" * 24, True, worker)  # type: ignore[arg-type]
    for base in _serve(handler):
        auth = {"Authorization": "Bearer " + "t" * 24, "Content-Type": "application/json"}
        assert _req(base + "/webhook/alertmanager", _alert())[0] == 401
        code, body = _req(base + "/webhook/alertmanager", _alert(), auth)
        assert code == 202 and json.loads(body)["queued"] == ["f00dfeed"]
        assert json.loads(_req(base + "/webhook/alertmanager", _alert(), auth)[1])["queued"] == []
        code, body = _req(base + "/webhook/change", {"service": "checkout", "type": "config"}, auth)
        assert code == 201 and json.loads(body)["id"] == "CHG-1"
        assert (
            _req(base + "/webhook/change", {"service": "ghost", "type": "config"}, auth)[0] == 400
        )
        # dashboard is behind login when not bound to loopback
        assert _req(base + "/")[0] in (200, 303) and "sign in" in _req(base + "/")[1]
        assert _req(base + "/healthz")[0] == 200
