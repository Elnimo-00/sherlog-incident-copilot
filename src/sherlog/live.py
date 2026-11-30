"""Live mode: turn an incoming alert into a snapshot directory the investigation runs on.

Snapshotting (rather than querying live during the investigation) means every tool sees
the same frozen data, results are reproducible, and the run folder records exactly what
the investigator looked at.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any

from sherlog.config import SherlogConfig
from sherlog.connectors.changes import read_changes
from sherlog.connectors.loki import fetch_logs
from sherlog.connectors.prometheus import fetch_metrics
from sherlog.engine.checkpoint import atomic_write
from sherlog.timeutil import iso, parse_ts


def _f(v: Any, default: float | None = None) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return default


def normalize_alertmanager(payload: dict[str, Any], cfg: SherlogConfig) -> list[dict[str, Any]]:
    """Alertmanager / Grafana webhook payload -> sherlog alerts (firing only).

    The alert rule tells sherlog what it measures via labels or annotations:
      sherlog_metric (default error_rate), sherlog_threshold, sherlog_op (> or <),
    and which service it is about via the `service` (or `job`/`app`) label.
    """
    out = []
    for a in payload.get("alerts", []):
        if a.get("status", payload.get("status")) != "firing":
            continue
        labels = {str(k): str(v) for k, v in (a.get("labels") or {}).items()}
        ann = {str(k): str(v) for k, v in (a.get("annotations") or {}).items()}

        def pick(
            key: str,
            default: str | None = None,
            ann: dict[str, str] = ann,
            labels: dict[str, str] = labels,
        ) -> str | None:
            return ann.get(key) or labels.get(key) or default

        service = labels.get("service") or labels.get("job") or labels.get("app") or ""
        metric = pick("sherlog_metric", "error_rate") or "error_rate"
        slo = (cfg.services.get(service) or {}).get("slo") or {}
        fp = (
            a.get("fingerprint")
            or hashlib.sha256(json.dumps(labels, sort_keys=True).encode()).hexdigest()[:16]
        )
        out.append(
            {
                "id": f"AM-{fp[:10]}",
                "fingerprint": fp,
                "name": labels.get("alertname", "alert"),
                "status": "firing",
                "source": "alertmanager",
                "service": service,
                "metric": metric,
                "op": pick("sherlog_op", ">"),
                "threshold": _f(pick("sherlog_threshold"), _f(slo.get(metric), 0.0)),
                "value": _f(pick("sherlog_value") or pick("value")),
                "fired_at": a.get("startsAt") or iso(time.time()),
                "summary": ann.get("summary")
                or ann.get("description")
                or labels.get("alertname", ""),
                "labels": labels,
            }
        )
    return out


def normalize_generic(rec: dict[str, Any]) -> dict[str, Any]:
    """A plain sherlog alert: {name, service, metric, threshold, op?, fired_at?, summary?}."""
    for k in ("name", "service", "metric", "threshold"):
        if k not in rec:
            raise ValueError(f"alert needs {k!r}")
    fp = (
        rec.get("fingerprint")
        or hashlib.sha256(f"{rec['name']}|{rec['service']}|{rec['metric']}".encode()).hexdigest()[
            :16
        ]
    )
    return {
        "id": str(rec.get("id") or f"AL-{fp[:10]}"),
        "fingerprint": str(fp),
        "name": str(rec["name"]),
        "status": "firing",
        "source": str(rec.get("source") or "webhook"),
        "service": str(rec["service"]),
        "metric": str(rec["metric"]),
        "op": str(rec.get("op") or ">"),
        "threshold": float(rec["threshold"]),
        "value": _f(rec.get("value")),
        "fired_at": str(rec.get("fired_at") or iso(time.time())),
        "summary": str(rec.get("summary") or rec["name"]),
        "labels": {str(k): str(v) for k, v in (rec.get("labels") or {}).items()},
    }


def build_snapshot(
    cfg: SherlogConfig, alert: dict[str, Any], out_dir: Path, end: float | None = None
) -> dict[str, Any]:
    """Fetch metrics, logs and changes for the incident window into out_dir.
    Returns the completed alert (value filled in, data_until set)."""
    if alert["service"] not in cfg.services:
        raise ValueError(
            f"alert is for service {alert['service']!r}, which is not in sherlog.yaml "
            f"(known: {sorted(cfg.services)})"
        )
    end = end or time.time()
    start = min(end - cfg.investigation.lookback_minutes * 60, parse_ts(alert["fired_at"]) - 1800)
    out_dir.mkdir(parents=True, exist_ok=True)
    metrics = fetch_metrics(cfg, start, end)
    if not metrics["series"]:
        raise RuntimeError("prometheus returned no data for any service; check `sherlog check`")
    logs = fetch_logs(cfg, start, end)
    changes = read_changes(cfg.resolve(cfg.changes_file), start, end)
    alert = dict(alert)
    vals = (metrics["series"].get(alert["service"]) or {}).get(alert["metric"])
    if alert.get("value") is None:
        recent = vals[-30:] if vals else []
        alert["value"] = round(sum(recent) / len(recent), 6) if recent else alert["threshold"]
    alert["data_until"] = iso(end)
    alert["scenario"] = "live"
    atomic_write(out_dir / "metrics.json", json.dumps(metrics))
    atomic_write(out_dir / "logs.jsonl", "".join(json.dumps(r) + "\n" for r in logs))
    atomic_write(out_dir / "changes.json", json.dumps(changes, indent=1))
    atomic_write(out_dir / "alert.json", json.dumps(alert, indent=1))
    atomic_write(
        out_dir / "manifest.json",
        json.dumps(
            {
                "mode": "live",
                "window": [iso(start), iso(end)],
                "log_lines": len(logs),
                "series": sum(len(v) for v in metrics["series"].values()),
                "changes": len(changes),
            },
            indent=1,
        ),
    )
    return alert
