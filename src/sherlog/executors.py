"""Executors carry out approved actions. sherlog itself never shells out or calls a cloud API.

- Simulator (demo): actions change which metric stream comes next.
- dry-run (live default): records the approved plan for a human to apply, then waits and
  verifies recovery from live metrics.
- webhook (live): POSTs each approved action as JSON to a URL you own (a CI job, ArgoCD
  hook, internal deploy API) and treats any non-2xx as a failure, which escalates.
"""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any, Protocol

from sherlog.sim.simulator import SIM_MESSAGES


class Executor(Protocol):
    def apply(self, action: dict[str, Any]) -> str: ...

    def post_metrics(self) -> dict[str, Any]: ...


def describe(action: dict[str, Any]) -> str:
    template = SIM_MESSAGES.get(str(action.get("action")), "{action}")
    try:
        return template.format(**action)
    except KeyError:
        return str(action.get("action"))


class LiveExecutor:
    def __init__(
        self,
        mode: str,
        run_id: str,
        out_dir: Path,
        fetch_metrics: Callable[[float, float], dict[str, Any]],
        url: str | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 15.0,
        wait_seconds: float = 300.0,
        window_seconds: float = 600.0,
        applied: list[dict[str, Any]] | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if mode not in ("dry-run", "webhook"):
            raise ValueError(f"unknown executor {mode!r} (dry-run | webhook)")
        if mode == "webhook" and not (url and url.startswith(("http://", "https://"))):
            raise ValueError("webhook executor needs an http(s) url")
        self.mode, self.run_id, self.out_dir = mode, run_id, out_dir
        self.fetch_metrics, self.url, self.headers = fetch_metrics, url, headers or {}
        self.timeout, self.wait, self.window = timeout, wait_seconds, window_seconds
        self.applied = list(applied or [])
        self.sleep, self.clock = sleep, clock

    def apply(self, action: dict[str, Any]) -> str:
        what = describe(action)
        self.applied.append(dict(action))
        if self.mode == "dry-run":
            return (
                f"[dry-run] approved: {what} (apply it now; sherlog verifies in {self.wait:.0f}s)"
            )
        assert self.url is not None
        url = self.url.replace("$service", str(action.get("service", "")))
        body = json.dumps({"run_id": self.run_id, "action": action, "description": what}).encode()
        req = urllib.request.Request(
            url,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", **self.headers},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                text = resp.read(300).decode(errors="replace")
                return f"[webhook] {what} -> HTTP {resp.status} {text.strip()[:200]}"
        except urllib.error.HTTPError as err:
            raise RuntimeError(f"executor webhook returned HTTP {err.code} for {what}") from err
        except OSError as err:
            raise RuntimeError(f"executor webhook unreachable for {what}: {err}") from err

    def post_metrics(self) -> dict[str, Any]:
        # one file per fix attempt, so a second fix is verified on fresh data
        cached = self.out_dir / f"post_metrics_{len(self.applied)}.json"
        if cached.exists():
            data: dict[str, Any] = json.loads(cached.read_text())
            return data
        self.sleep(self.wait)
        end = self.clock()
        data = self.fetch_metrics(end - self.window, end)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        cached.write_text(json.dumps(data))
        return data
