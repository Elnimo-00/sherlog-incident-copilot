"""The change log: deploys, config changes, flag flips. CI appends; sherlog reads.

One JSON object per line. Minimal record:
  {"service": "checkout", "type": "deploy", "summary": "checkout 1.15.0",
   "from_version": "1.14.2", "to_version": "1.15.0"}
"""

from __future__ import annotations

import fcntl
import json
import time
from pathlib import Path
from typing import Any

from sherlog.timeutil import iso, parse_ts

TYPES = ("deploy", "config", "flag", "ops")


def normalize(rec: dict[str, Any], services: set[str] | None = None) -> dict[str, Any]:
    if not isinstance(rec, dict):
        raise ValueError("change must be a JSON object")
    svc, typ = str(rec.get("service") or ""), str(rec.get("type") or "")
    if not svc:
        raise ValueError("change needs a service")
    if services is not None and svc not in services:
        raise ValueError(f"unknown service {svc!r}")
    if typ not in TYPES:
        raise ValueError(f"type must be one of {TYPES}")
    details = dict(rec.get("details") or {})
    for k in ("from_version", "to_version", "flag", "state", "key", "old", "new"):
        if k in rec:
            details[k] = rec[k]
    if typ == "deploy" and not (details.get("from_version") and details.get("to_version")):
        raise ValueError("a deploy needs from_version and to_version (rollback targets)")
    if typ == "flag" and "flag" not in details:
        raise ValueError("a flag change needs details.flag")
    when = rec.get("ts") or iso(time.time())
    parse_ts(str(when))
    return {
        "id": str(rec.get("id") or ""),
        "ts": str(when),
        "type": typ,
        "service": svc,
        "summary": str(rec.get("summary") or f"{typ} {svc}")[:300],
        "author": str(rec.get("author") or "unknown")[:100],
        "details": details,
    }


def append_change(
    path: Path, rec: dict[str, Any], services: set[str] | None = None
) -> dict[str, Any]:
    change = normalize(rec, services)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a+") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        fh.seek(0)
        n = sum(1 for line in fh if line.strip())
        if not change["id"]:
            change["id"] = f"CHG-{n + 1}"
        fh.seek(0, 2)
        fh.write(json.dumps(change) + "\n")
    return change


def read_changes(path: Path, start: float, end: float) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        c = json.loads(line)
        if start <= parse_ts(c["ts"]) <= end:
            out.append(c)
    return sorted(out, key=lambda c: parse_ts(c["ts"]))
