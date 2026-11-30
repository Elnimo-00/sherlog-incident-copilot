"""Local dashboard (stdlib http.server). Binds to 127.0.0.1 only; on a remote box, reach it
through an SSH tunnel. State-changing POSTs need a per-process CSRF token and a same-host
Origin, and every rendered value is HTML-escaped."""

from __future__ import annotations

import hmac
import json
import re
import secrets
import threading
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from sherlog.engine.checkpoint import read_snapshot
from sherlog.engine.tracing import read_trace
from sherlog.sim.scenarios import SCENARIOS
from sherlog.web.render import page, run_page, runs_page, trace_html
from sherlog.workflow.runner import list_runs, resume_run, runs_dir, start_run

RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,80}$")
_lock = threading.Lock()  # one graph segment at a time keeps sqlite + snapshots simple


def make_handler(root: Path, csrf: str, provider: str | None) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "sherlog"

        def log_message(self, fmt: str, *args: Any) -> None:
            pass

        def _send(self, code: int, body: str, ctype: str = "text/html; charset=utf-8") -> None:
            data = body.encode()
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
                "form-action 'self'",
            )
            self.end_headers()
            self.wfile.write(data)

        def _redirect(self, to: str) -> None:
            self.send_response(303)
            self.send_header("Location", to)
            self.end_headers()

        def _snap(self, rid: str) -> dict[str, Any] | None:
            if not RUN_ID.match(rid):
                return None
            p = root / rid / "state.json"
            return read_snapshot(p) if p.exists() else None

        def do_GET(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            try:
                if path == "/":
                    self._send(200, runs_page(list_runs(root), [s.id for s in SCENARIOS], csrf))
                    return
                m = re.match(r"^/runs/([^/]+)(/trace|\.json)?$", path)
                if m and (snap := self._snap(m.group(1))) is not None:
                    if m.group(2) == "/trace":
                        recs = read_trace(root / m.group(1) / "trace.jsonl")
                        self._send(200, trace_html(recs, m.group(1)))
                    elif m.group(2) == ".json":
                        self._send(200, json.dumps(snap, indent=1), "application/json")
                    else:
                        self._send(200, run_page(snap, csrf))
                    return
                self._send(404, page("not found", "<p>not found</p>"))
            except Exception:
                traceback.print_exc()
                self._send(500, page("error", "<p>internal error (see server log)</p>"))

        def _form(self) -> dict[str, str] | None:
            origin = self.headers.get("Origin")
            host = self.headers.get("Host", "")
            if origin and urllib.parse.urlparse(origin).netloc != host:
                return None
            n = min(int(self.headers.get("Content-Length") or 0), 10_000)
            form = {k: v[0] for k, v in urllib.parse.parse_qs(self.rfile.read(n).decode()).items()}
            if not hmac.compare_digest(form.get("csrf", ""), csrf):
                return None
            return form

        def do_POST(self) -> None:
            path = urllib.parse.urlparse(self.path).path
            form = self._form()
            if form is None:
                self._send(403, page("forbidden", "<p>bad CSRF token or cross-origin request</p>"))
                return
            try:
                if path == "/investigate":
                    scen = form.get("scenario", "")
                    if scen not in {s.id for s in SCENARIOS}:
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
                    with _lock:
                        resume_run(
                            m.group(1),
                            decision,
                            note=form.get("note", "")[:500],
                            by="on-call (dashboard)",
                            root=root,
                        )
                    self._redirect(f"/runs/{m.group(1)}")
                    return
                self._send(404, page("not found", "<p>not found</p>"))
            except Exception as err:
                traceback.print_exc()
                self._send(500, page("error", f"<p>{type(err).__name__}</p>"))

    return Handler


def serve(port: int = 8765, root: Path | None = None, provider: str | None = None) -> None:
    root = root or runs_dir()
    root.mkdir(parents=True, exist_ok=True)
    csrf = secrets.token_urlsafe(24)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), make_handler(root, csrf, provider))
    print(f"sherlog dashboard on http://127.0.0.1:{port}  (runs: {root})", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
