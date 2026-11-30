"""Prometheus: range queries onto a fixed time grid, as the analysis tools expect."""

from __future__ import annotations

import math
from typing import Any

from sherlog.config import SherlogConfig
from sherlog.connectors.http import ConnectorError, get_json


class Prometheus:
    def __init__(self, url: str, headers: dict[str, str] | None = None, step: int = 10) -> None:
        self.url, self.headers, self.step = url, headers or {}, step

    def range(self, query: str, start: float, end: float) -> list[float] | None:
        """Values on the grid start, start+step, ... (< end). None if the query matched
        nothing. Gaps and NaN are forward-filled (0 before the first sample)."""
        data = get_json(
            self.url,
            "/api/v1/query_range",
            {"query": query, "start": f"{start:.3f}", "end": f"{end:.3f}", "step": self.step},
            self.headers,
        )
        if data.get("status") != "success":
            raise ConnectorError(f"prometheus error for {query!r}: {data.get('error')}")
        result = data["data"]["result"]
        if not result:
            return None
        points: dict[int, float] = {}
        for t, v in result[0]["values"]:  # queries should aggregate to one series
            f = float(v)
            if math.isfinite(f):
                points[round((float(t) - start) / self.step)] = f
        n = max(1, int((end - start) // self.step))
        out, last = [], 0.0
        for i in range(n):
            last = points.get(i, last)
            out.append(round(last, 6))
        return out

    def ready(self) -> bool:
        data = get_json(self.url, "/api/v1/query", {"query": "1"}, self.headers)
        return bool(data.get("status") == "success")


def fetch_metrics(cfg: SherlogConfig, start: float, end: float) -> dict[str, Any]:
    """{"start": iso, "step": s, "series": {service: {metric: [..]}}} for every service."""
    from sherlog.timeutil import iso

    prom = Prometheus(cfg.prometheus.url, cfg.prometheus.headers, cfg.prometheus.step_seconds)
    start = start - start % prom.step
    series: dict[str, dict[str, list[float]]] = {}
    for svc in cfg.services:
        for metric, q in cfg.metric_queries(svc).items():
            vals = prom.range(q, start, end)
            if vals is not None:
                series.setdefault(svc, {})[metric] = vals
    return {"start": iso(start), "step": prom.step, "series": series}
