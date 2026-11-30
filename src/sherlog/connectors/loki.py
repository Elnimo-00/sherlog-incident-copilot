"""Loki: pull an incident window of logs per service into sherlog's log format."""

from __future__ import annotations

import json
import re
from typing import Any

from sherlog.config import SherlogConfig
from sherlog.connectors.http import get_json
from sherlog.timeutil import iso

PAGE = 5000  # Loki's default max_entries_limit_per_query
LEVEL = re.compile(r"\b(FATAL|CRITICAL|ERROR|WARN(?:ING)?|INFO|DEBUG)\b", re.I)
LEVEL_KEYS = ("level", "lvl", "severity", "log.level")
MSG_KEYS = ("msg", "message", "log", "event")
TRACE_KEYS = ("trace_id", "traceId", "traceid", "trace")


def _norm_level(v: str) -> str:
    v = v.upper()
    return {"WARNING": "WARN", "CRITICAL": "ERROR", "FATAL": "ERROR", "ERR": "ERROR"}.get(v, v)


def parse_line(service: str, ts_ns: int, line: str, labels: dict[str, str]) -> dict[str, Any]:
    """JSON lines are split into level/msg/trace_id/fields; anything else is kept as the
    message with the level sniffed from the text."""
    rec: dict[str, Any] = {}
    if line.startswith("{"):
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            rec = {}
    if isinstance(rec, dict) and rec:
        level = next((str(rec.pop(k)) for k in LEVEL_KEYS if k in rec), labels.get("level", "INFO"))
        msg = next((str(rec.pop(k)) for k in MSG_KEYS if k in rec), "")
        trace = next((str(rec.pop(k)) for k in TRACE_KEYS if k in rec), None)
        for k in ("ts", "time", "timestamp", "@timestamp", "service"):
            rec.pop(k, None)
        fields = {k: v for k, v in rec.items() if isinstance(v, str | int | float | bool)}
    else:
        m = LEVEL.search(line)
        level = m.group(1) if m else labels.get("level", "INFO")
        msg, trace, fields = line, None, {}
    return {
        "ts": iso(ts_ns / 1e9),
        "service": service,
        "level": _norm_level(level),
        "msg": msg or line,
        "trace_id": trace,
        "fields": fields,
    }


def fetch_logs(cfg: SherlogConfig, start: float, end: float) -> list[dict[str, Any]]:
    if cfg.loki is None:
        return []
    lk = cfg.loki
    out: list[dict[str, Any]] = []
    for svc in cfg.services:
        query = lk.query.replace("$service", svc)
        cursor, got = int(start * 1e9), 0
        while got < lk.max_lines_per_service:
            data = get_json(
                lk.url,
                "/loki/api/v1/query_range",
                {
                    "query": query,
                    "start": cursor,
                    "end": int(end * 1e9),
                    "limit": min(PAGE, lk.max_lines_per_service - got),
                    "direction": "forward",
                },
                lk.headers,
            )
            rows = [
                (int(ts), line, stream.get("stream", {}))
                for stream in data["data"]["result"]
                for ts, line in stream["values"]
            ]
            if not rows:
                break
            rows.sort(key=lambda r: r[0])
            out += [parse_line(svc, ts, line, labels) for ts, line, labels in rows]
            got += len(rows)
            if len(rows) < PAGE:
                break
            cursor = rows[-1][0] + 1
    out.sort(key=lambda r: r["ts"])
    return out
