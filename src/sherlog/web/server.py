"""sherlog server: dashboard + webhooks (stdlib http.server).

- Dashboard: run list, approve/reject, traces. Binds to 127.0.0.1 by default.
- Webhooks (live mode): POST /webhook/alertmanager (Alertmanager/Grafana), /webhook/alert
  (plain JSON), /webhook/change (deploys from CI). They need `Authorization: Bearer
  $SHERLOG_TOKEN`.
- Binding to anything but loopback requires SHERLOG_TOKEN; the dashboard then asks for it
  once and keeps an HttpOnly, SameSite=Strict cookie.
- Approve/reject posts carry a per-process CSRF token and must be same-origin. Every value
  rendered is HTML-escaped (log lines are attacker-controlled).
"""

from __future__ import annotations

import functools
import hmac
import ipaddress
import json
import os
import queue
import re
import secrets
import threading
import traceback
import urllib.parse
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from sherlog.engine.checkpoint import read_snapshot
from sherlog.engine.tracing import read_trace
from sherlog.web.render import login_page, page, run_page, runs_page, trace_html
from sherlog.workflow.runner import list_runs, resume_run, runs_dir, start_run

RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$")
MAX_BODY = 1_000_000
_lock = threading.Lock()  # one graph segment at a time keeps sqlite + snapshots simple


class Worker:
    """Runs investigations one at a time in the background, deduplicating by fingerprint
    (Alertmanager re-sends firing alerts every repeat_interval)."""

    def __init__(self) -> None:
        self.q: queue.Queue[tuple[str, Callable[[], Any]]] = queue.Queue()
        self.in_flight: set[str] = set()
        self.guard = threading.Lock()
        threading.Thread(target=self._loop, daemon=True, name="sherlog-worker").start()

    def submit(self, key: str, job: Callable[[], Any]) -> bool:
        with self.guard:
            if key in self.in_flight:
                return False
            self.in_flight.add(key)
        self.q.put((key, job))
        return True

    def _loop(self) -> None:
        while True:
            key, job = self.q.get()
            try:
                with _lock:
                    job()
            except Exception:
                traceback.print_exc()
            finally:
                with self.guard:
                    self.in_flight.discard(key)


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host == "localhost"


def make_handler(
    root: Path,
    csrf: str,
    provider: str | None,
    cfg: Any = None,
    token: str | None = None,
    require_login: bool = False,
    worker: Worker | None = None,
) -> type[BaseHTTPRequestHandler]:
    from sherlog.sim.scenarios import SCENARIOS

    scenario_ids = [] if cfg else [s.id for s in SCENARIOS]

    class Handler(BaseHTTPRequestHandler):
        server_version = "sherlog"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        # ---------------------------------------------------------------- helpers
        def _send(
            self,
            code: int,
            body: str,
            ctype: str = "text/html; charset=utf-8",
            headers: dict[str, str] | None = None,
        ) -> None:
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
                "form-action 'self'",
            )
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _json(self, code: int, obj: Any) -> None:
            self._send(code, json.dumps(obj), "application/json")

        def _redirect(self, to: str, headers: dict[str, str] | None = None) -> None:
            self.send_response(303)
            self.send_header("Location", to)
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()

        def _bearer_ok(self) -> bool:
            if not token:
                return False
            auth = self.headers.get("Authorization", "")
            return auth.startswith("Bearer ") and hmac.compare_digest(auth[7:], token)

        def _cookie_ok(self) -> bool:
            if not require_login:
                return True
            if self._bearer_ok():
                return True
            for part in self.headers.get("Cookie", "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "sherlog_token" and token and hmac.compare_digest(v, token):
                    return True
            return False

        def _body(self) -> bytes:
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                raise ValueError("body too large")
            return self.rfile.read(n)

        def _snap(self, rid: str) -> dict[str, Any] | None:
            if not RUN_ID.match(rid):
                return None
            p = root / rid / "state.json"
            return read_snapshot(p) if p.exists() else None

        def _live_info(self) -> dict[str, Any] | None:
            if not cfg:
                return None
            return {
                "platform": cfg.platform,
                "services": sorted(cfg.services),
                "prometheus": cfg.prometheus.url,
                "loki": cfg.loki.url if cfg.loki else "not configured",
                "executor": cfg.executor.type,
                "in_flight": sorted(worker.in_flight) if worker else [],
            }

        # ---------------------------------------------------------------- GET
        def do_GET(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            if path == "/healthz":
                self._json(200, {"ok": True, "mode": "live" if cfg else "demo"})
                return
            if path == "/login":
                self._send(200, login_page())
                return
            if not self._cookie_ok():
                self._redirect("/login")
                return
            try:
                if path == "/":
                    self._send(
                        200, runs_page(list_runs(root), scenario_ids, csrf, self._live_info())
                    )
                    return
                m = re.match(r"^/runs/([^/]+?)(/trace|\.json)?$", path)
                if m and (snap := self._snap(m.group(1))) is not None:
                    if m.group(2) == "/trace":
                        recs = read_trace(root / m.group(1) / "trace.jsonl")
                        self._send(200, trace_html(recs, m.group(1)))
                    elif m.group(2) == ".json":
                        self._json(200, snap)
                    else:
                        self._send(200, run_page(snap, csrf))
                    return
                self._send(404, page("not found", "<p>not found</p>"))
            except Exception:
                traceback.print_exc()
                self._send(500, page("error", "<p>internal error (see server log)</p>"))

        # ---------------------------------------------------------------- POST
        def _form(self) -> dict[str, str] | None:
            origin = self.headers.get("Origin")
            host = self.headers.get("Host", "")
            if origin and urllib.parse.urlparse(origin).netloc != host:
                return None
            form = {k: v[0] for k, v in urllib.parse.parse_qs(self._body().decode()).items()}
            if not hmac.compare_digest(form.get("csrf", ""), csrf):
                return None
            return form

        def do_POST(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            try:
                if path.startswith("/webhook/"):
                    self._webhook(path)
                    return
                if path == "/login":
                    creds = {
                        k: v[0] for k, v in urllib.parse.parse_qs(self._body().decode()).items()
                    }
                    if token and hmac.compare_digest(creds.get("token", ""), token):
                        secure = bool(cfg and cfg.notify.public_url.startswith("https://"))
                        cookie = (
                            f"sherlog_token={token}; HttpOnly; SameSite=Strict; Path=/; "
                            f"Max-Age=43200{'; Secure' if secure else ''}"
                        )
                        self._redirect("/", {"Set-Cookie": cookie})
                    else:
                        self._send(403, login_page(error=True))
                    return
                if not self._cookie_ok():
                    self._send(403, page("forbidden", "<p>sign in first</p>"))
                    return
                form = self._form()
                if form is None:
                    self._send(
                        403, page("forbidden", "<p>bad CSRF token or cross-origin request</p>")
                    )
                    return
                if path == "/investigate" and not cfg:
                    scen = form.get("scenario", "")
                    if scen not in scenario_ids:
                        self._send(400, page("bad request", "<p>unknown scenario</p>"))
                        return
                    with _lock:
                        r = start_run(
                            scen, provider=provider, auto_approve=form.get("auto") == "1", root=root
                        )
                    self._redirect(f"/runs/{r.run_id}")
                    return
                m = re.match(r"^/runs/([^/]+)/decision$", path)
                if m and self._snap(m.group(1)) is not None:
                    decision = form.get("decision", "")
                    if decision not in ("approve", "reject"):
                        self._send(
                            400, page("bad request", "<p>decision must be approve/reject</p>")
                        )
                        return
                    rid, note = m.group(1), form.get("note", "")[:500]
                    job = functools.partial(
                        resume_run, rid, decision, note=note, by="on-call (dashboard)", root=root
                    )
                    if worker:  # live: verification waits for the fix to take effect
                        worker.submit(f"resume:{rid}", job)
                    else:
                        with _lock:
                            job()
                    self._redirect(f"/runs/{rid}")
                    return
                self._send(404, page("not found", "<p>not found</p>"))
            except ValueError as err:
                self._json(400, {"error": str(err)})
            except Exception as err:
                traceback.print_exc()
                self._send(500, page("error", f"<p>{type(err).__name__}</p>"))

        def _webhook(self, path: str) -> None:
            if not cfg:
                self._json(404, {"error": "webhooks need a sherlog.yaml (live mode)"})
                return
            if not self._bearer_ok():
                self._json(401, {"error": "missing or wrong bearer token"})
                return
            payload = json.loads(self._body() or b"{}")
            from sherlog.live import normalize_alertmanager, normalize_generic
            from sherlog.workflow.runner import open_incidents, start_live_run

            if path == "/webhook/change":
                from sherlog.connectors.changes import append_change

                change = append_change(cfg.resolve(cfg.changes_file), payload, set(cfg.services))
                self._json(201, change)
                return
            if path == "/webhook/alertmanager":
                alerts = normalize_alertmanager(payload, cfg)
            elif path == "/webhook/alert":
                alerts = [normalize_generic(payload)]
            else:
                self._json(404, {"error": "unknown webhook"})
                return
            open_fps = open_incidents(root)
            queued, skipped = [], []
            for a in alerts:
                if a["service"] not in cfg.services:
                    skipped.append(
                        {
                            "fingerprint": a["fingerprint"],
                            "reason": f"unknown service {a['service']!r}",
                        }
                    )
                elif a["fingerprint"] in open_fps:
                    skipped.append(
                        {
                            "fingerprint": a["fingerprint"],
                            "reason": f"open as {open_fps[a['fingerprint']]}",
                        }
                    )
                elif worker and worker.submit(
                    a["fingerprint"], functools.partial(start_live_run, a, cfg, provider=provider)
                ):
                    queued.append(a["fingerprint"])
                else:
                    skipped.append(
                        {"fingerprint": a["fingerprint"], "reason": "already investigating"}
                    )
            self._json(202, {"queued": queued, "skipped": skipped})

    return Handler


def serve(
    port: int = 8765,
    root: Path | None = None,
    provider: str | None = None,
    host: str = "127.0.0.1",
    cfg: Any = None,
) -> None:
    token = os.environ.get("SHERLOG_TOKEN") or None
    loopback = _is_loopback(host)
    if not loopback and not token:
        raise SystemExit(f"refusing to listen on {host} without SHERLOG_TOKEN set")
    if token and len(token) < 16:
        raise SystemExit("SHERLOG_TOKEN must be at least 16 characters")
    if cfg is not None:
        root = cfg.resolve(cfg.runs_dir)
    root = root or runs_dir()
    root.mkdir(parents=True, exist_ok=True)
    csrf = secrets.token_urlsafe(24)
    worker = Worker() if cfg is not None else None
    handler = make_handler(
        root, csrf, provider, cfg, token, require_login=not loopback, worker=worker
    )
    httpd = ThreadingHTTPServer((host, port), handler)
    mode = f"live ({len(cfg.services)} services)" if cfg else "demo"
    print(f"sherlog {mode} on http://{host}:{port}  (runs: {root})", flush=True)
    if cfg and not token:
        print("  webhooks disabled: set SHERLOG_TOKEN to accept alerts and changes", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
