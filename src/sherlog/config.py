"""sherlog.yaml: describes your system (services, dependencies, SLOs) and where to read
from (Prometheus, Loki, a change log) and how approved actions are carried out.

Strings may reference environment variables as ${VAR} or ${VAR:-default}, so secrets stay
out of the file.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from sherlog.topology import Catalog, catalog_from_dict

ENV = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")

DEFAULT_METRICS = {
    "error_rate": (
        '(sum(rate(http_requests_total{service="$service",code=~"5.."}[1m])) or vector(0))'
        ' / clamp_min(sum(rate(http_requests_total{service="$service"}[1m])), 1e-9)'
    ),
    "latency_p99_ms": (
        "1000 * histogram_quantile(0.99, sum by (le) "
        '(rate(http_request_duration_seconds_bucket{service="$service"}[1m])))'
    ),
    "request_rate": 'sum(rate(http_requests_total{service="$service"}[1m]))',
    "cpu_pct": '100 * sum(rate(process_cpu_seconds_total{service="$service"}[1m]))',
    "memory_mb": 'sum(process_resident_memory_bytes{service="$service"}) / 1048576',
}


class _C(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PrometheusConfig(_C):
    url: str
    headers: dict[str, str] = Field(default_factory=dict)
    step_seconds: int = 10
    metrics: dict[str, str] = Field(default_factory=lambda: dict(DEFAULT_METRICS))


class LokiConfig(_C):
    url: str
    headers: dict[str, str] = Field(default_factory=dict)  # e.g. X-Scope-OrgID
    query: str = '{service="$service"}'
    max_lines_per_service: int = 20000


class ExecutorConfig(_C):
    type: Literal["dry-run", "webhook"] = "dry-run"
    url: str | None = None  # may contain $service
    headers: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = 15


class VerifyConfig(_C):
    wait_seconds: float = 300
    window_seconds: float = 600


class NotifyConfig(_C):
    slack_webhook_url: str | None = None
    public_url: str = "http://127.0.0.1:8765"


class InvestigationConfig(_C):
    lookback_minutes: int = 180
    provider: Literal["offline", "anthropic"] | None = None
    auto_approve: bool = False


class SherlogConfig(_C):
    platform: str = "production"
    services: dict[str, dict[str, Any]]
    flags: dict[str, dict[str, Any]] = Field(default_factory=dict)
    limits: dict[str, Any] = Field(default_factory=dict)
    runbook_dirs: list[str] = Field(default_factory=list)
    prometheus: PrometheusConfig
    loki: LokiConfig | None = None
    changes_file: str = "sherlog-data/changes.jsonl"
    runs_dir: str = "runs"
    executor: ExecutorConfig = Field(default_factory=ExecutorConfig)
    verify: VerifyConfig = Field(default_factory=VerifyConfig)
    notify: NotifyConfig = Field(default_factory=NotifyConfig)
    investigation: InvestigationConfig = Field(default_factory=InvestigationConfig)
    path: str | None = None  # where it was loaded from (relative paths resolve against it)

    def catalog(self) -> Catalog:
        return catalog_from_dict(
            {
                "platform": self.platform,
                "services": self.services,
                "flags": self.flags,
                "limits": self.limits,
                "runbook_dirs": [str(self.resolve(d)) for d in self.runbook_dirs],
            }
        )

    def metric_queries(self, service: str) -> dict[str, str]:
        """Global templates with $service filled in, then per-service overrides
        (`services.<name>.metrics`; set a metric to null to skip it)."""
        out = {m: q.replace("$service", service) for m, q in self.prometheus.metrics.items()}
        for m, q in ((self.services.get(service) or {}).get("metrics") or {}).items():
            if q is None:
                out.pop(m, None)
            else:
                out[m] = str(q).replace("$service", service)
        return out

    def resolve(self, p: str) -> Path:
        path = Path(p)
        if path.is_absolute() or not self.path:
            return path
        return Path(self.path).parent / path


def _expand(obj: Any) -> Any:
    if isinstance(obj, str):
        return ENV.sub(lambda m: os.environ.get(m.group(1), m.group(2) or ""), obj)
    if isinstance(obj, dict):
        return {k: _expand(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_expand(v) for v in obj]
    return obj


def find_config(explicit: str | None = None) -> Path | None:
    for cand in (explicit, os.environ.get("SHERLOG_CONFIG"), "sherlog.yaml"):
        if cand and Path(cand).is_file():
            return Path(cand)
    if explicit:
        raise FileNotFoundError(f"config {explicit} not found")
    return None


def load_config(path: Path) -> SherlogConfig:
    raw = _expand(yaml.safe_load(path.read_text()) or {})
    raw["path"] = str(path.resolve())
    cfg = SherlogConfig.model_validate(raw)
    cfg.catalog()  # validate services early
    for name, spec in cfg.services.items():
        for dep in (spec or {}).get("depends_on", []):
            if dep not in cfg.services:
                raise ValueError(f"service {name} depends on unknown service {dep!r}")
    return cfg


TEMPLATE = """\
# sherlog.yaml - describe your system once; sherlog investigates alerts against it.
# Strings can use ${ENV_VAR} or ${ENV_VAR:-default}.
platform: production

# Every service sherlog should know about. depends_on drives blast radius and root-cause
# search; slo is used for severity and to verify a fix actually worked.
services:
  api-gateway:
    user_facing: true                       # its errors are what users see
    depends_on: [checkout]
    slo: {error_rate: 0.01, latency_p99_ms: 800}
  checkout:
    revenue_critical: true
    owner: payments-team
    depends_on: [postgres]
    slo: {error_rate: 0.01, latency_p99_ms: 1200}
  postgres:
    kind: stateful                          # never restarted/scaled by sherlog
    metrics:                                # per-service PromQL overrides
      error_rate: null
      cpu_pct: 'avg(rate(node_cpu_seconds_total{mode!="idle",instance=~"postgres.*"}[1m])) * 100'

# Feature flags sherlog may propose toggling (anything else is refused by policy).
flags: {}
#  checkout.new_pricing: {owner: payments-team, default: false}

prometheus:
  url: ${PROMETHEUS_URL:-http://localhost:9090}
  # PromQL templates per metric; $service is replaced with each service name.
  # The defaults assume http_requests_total / http_request_duration_seconds with a
  # `service` label. Change them to match your instrumentation.
  # metrics:
  #   error_rate: 'sum(rate(http_requests_total{service="$service",code=~"5.."}[1m])) / sum(rate(http_requests_total{service="$service"}[1m]))'

loki:
  url: ${LOKI_URL:-http://localhost:3100}
  query: '{service="$service"}'
  # headers: {X-Scope-OrgID: tenant-1}

# Deploys/config changes. Your CI appends to it with `sherlog record-change` or
# POST /webhook/change. Without it sherlog can't tie an incident to a change.
changes_file: sherlog-data/changes.jsonl
runs_dir: sherlog-data/runs

# What happens after a human approves a fix:
#   dry-run  -> sherlog records the approved action; you apply it; sherlog verifies
#   webhook  -> sherlog POSTs {"run_id", "action", "description"} to your URL
executor:
  type: dry-run
  # url: https://deploy.internal/sherlog-actions
  # headers: {Authorization: "Bearer ${DEPLOY_TOKEN}"}

verify:
  wait_seconds: 300        # let the fix take effect before checking SLOs
  window_seconds: 600

notify:
  slack_webhook_url: ${SLACK_WEBHOOK_URL:-}
  public_url: ${SHERLOG_PUBLIC_URL:-http://127.0.0.1:8765}

investigation:
  lookback_minutes: 180
  # provider: anthropic    # default: anthropic if ANTHROPIC_API_KEY is set, else offline
"""
