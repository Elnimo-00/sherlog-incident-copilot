"""Scenario-scoped, read-only data access for tools.

The store can open exactly four files from a scenario directory. Ground truth and the
post-fix metric streams are not on the list, so no tool (and therefore no model) can
read them; only the simulator does. Logs are redacted as they are loaded.
"""

from __future__ import annotations

import bisect
import json
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from sherlog.safety.redact import Redactor
from sherlog.timeutil import parse_ts

ALLOWED_FILES = frozenset({"logs.jsonl", "metrics.json", "changes.json", "alert.json"})


class ScopeError(PermissionError):
    pass


@dataclass(frozen=True)
class LogLine:
    epoch: float
    ts: str
    service: str
    level: str
    msg: str
    trace_id: str | None
    fields: dict[str, Any]
    text: str  # msg + flattened fields, for searching (user agents live in fields)

    def public(self) -> dict[str, Any]:
        return {
            "ts": self.ts,
            "service": self.service,
            "level": self.level,
            "msg": self.msg,
            "trace_id": self.trace_id,
            "fields": self.fields,
        }


def _redact_obj(obj: Any, r: Redactor) -> Any:
    if isinstance(obj, str):
        return r(obj)
    if isinstance(obj, dict):
        return {k: _redact_obj(v, r) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_redact_obj(v, r) for v in obj]
    return obj


class ScenarioStore:
    def __init__(self, scenario_dir: Path) -> None:
        self.dir = scenario_dir.resolve()
        if not (self.dir / "alert.json").exists():
            raise FileNotFoundError(f"no scenario data in {self.dir} (run `sherlog generate-data`)")
        self.redactor = Redactor()
        self.alert: dict[str, Any] = _redact_obj(
            json.loads(self._read("alert.json")), self.redactor
        )
        self.changes: list[dict[str, Any]] = _redact_obj(
            json.loads(self._read("changes.json")), self.redactor
        )
        for c in self.changes:
            c["epoch"] = parse_ts(c["ts"])
        m = json.loads(self._read("metrics.json"))
        self.metric_start = parse_ts(m["start"])
        self.metric_step = int(m["step"])
        self.series: dict[str, dict[str, list[float]]] = m["series"]
        self.data_until = parse_ts(self.alert["data_until"])
        self._logs: dict[str, list[LogLine]] | None = None
        self._log_epochs: dict[str, list[float]] = {}

    def _read(self, name: str) -> str:
        if name not in ALLOWED_FILES:
            raise ScopeError(f"tools may not read {name!r}")
        path = (self.dir / name).resolve()
        if path.parent != self.dir:
            raise ScopeError(f"path escapes scenario directory: {name!r}")
        return path.read_text()

    @property
    def window_start(self) -> float:
        return self.metric_start

    @property
    def logs(self) -> dict[str, list[LogLine]]:
        if self._logs is None:
            by: dict[str, list[LogLine]] = {}
            r = self.redactor
            for raw in self._read("logs.jsonl").splitlines():
                rec = json.loads(raw)
                fields = rec.get("fields") or {}
                msg = r(rec["msg"])
                fields = _redact_obj(fields, r) if fields else {}
                flat = " ".join(f"{k}={v}" for k, v in fields.items())
                line = LogLine(
                    parse_ts(rec["ts"]),
                    rec["ts"],
                    rec["service"],
                    rec["level"],
                    msg,
                    rec.get("trace_id"),
                    fields,
                    f"{msg} {flat}",
                )
                by.setdefault(line.service, []).append(line)
            self._logs = by
            self._log_epochs = {s: [ln.epoch for ln in lines] for s, lines in by.items()}
        return self._logs

    def services_with_logs(self) -> list[str]:
        return sorted(self.logs)

    def log_slice(self, service: str | None, start: float, end: float) -> list[LogLine]:
        logs = self.logs
        services = [service] if service else sorted(logs)
        out: list[LogLine] = []
        for s in services:
            if s not in logs:
                continue
            ep = self._log_epochs[s]
            lo, hi = bisect.bisect_left(ep, start), bisect.bisect_left(ep, end)
            out.extend(logs[s][lo:hi])
        if service is None:
            out.sort(key=lambda ln: ln.epoch)
        return out

    def metric(self, service: str, metric: str) -> list[float]:
        if service not in self.series:
            raise KeyError(f"unknown service {service!r}; known: {sorted(self.series)}")
        if metric not in self.series[service]:
            raise KeyError(
                f"{service} has no metric {metric!r}; available: {sorted(self.series[service])}"
            )
        return self.series[service][metric]

    def metric_index(self, epoch: float) -> int:
        return int((epoch - self.metric_start) // self.metric_step)

    def metric_slice(
        self, service: str, metric: str, start: float, end: float
    ) -> tuple[list[float], list[float]]:
        values = self.metric(service, metric)
        lo = max(0, self.metric_index(start))
        hi = min(len(values), max(lo, self.metric_index(end)))
        times = [self.metric_start + i * self.metric_step for i in range(lo, hi)]
        return times, values[lo:hi]


@lru_cache(maxsize=16)
def load_store(scenario_dir: str) -> ScenarioStore:
    """Process-wide cache: parsing 100k+ log lines once per scenario, not per run."""
    return ScenarioStore(Path(scenario_dir))
