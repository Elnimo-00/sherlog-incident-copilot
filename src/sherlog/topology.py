"""Service catalog: dependency graph, SLOs and flag registry loaded from services.yaml."""

from __future__ import annotations

from functools import lru_cache
from importlib import resources
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field


class Service(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    kind: str = "service"  # service | stateful | queue | external
    tier: str = "2"
    owner: str = "unknown"
    replicas: int = 1
    depends_on: list[str] = Field(default_factory=list)
    slo: dict[str, float] = Field(default_factory=dict)
    user_facing: bool = False
    revenue_critical: bool = False


class Catalog(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: str
    services: dict[str, Service]
    external: dict[str, dict[str, str]] = Field(default_factory=dict)
    flags: dict[str, dict[str, Any]] = Field(default_factory=dict)
    limits: dict[str, Any] = Field(default_factory=dict)
    runbook_dirs: list[str] = Field(default_factory=list)

    def edge(self) -> list[str]:
        """User-facing entry points (their errors are what users see)."""
        out = [n for n, s in self.services.items() if s.user_facing]
        return out or [n for n in self.services if not self.upstream(n)][:3]

    def critical(self) -> list[str]:
        return [n for n, s in self.services.items() if s.revenue_critical]

    def upstream(self, service: str) -> list[str]:
        """Services that (transitively) call `service` — they feel its failures."""
        out: set[str] = set()
        frontier = [service]
        while frontier:
            cur = frontier.pop()
            for name, svc in self.services.items():
                if cur in svc.depends_on and name not in out:
                    out.add(name)
                    frontier.append(name)
        return sorted(out)

    def downstream(self, service: str) -> list[str]:
        """Services that `service` (transitively) depends on — possible causes."""
        out: set[str] = set()
        frontier = [service]
        while frontier:
            cur = frontier.pop()
            deps = self.services[cur].depends_on if cur in self.services else []
            for dep in deps:
                if dep not in out:
                    out.add(dep)
                    frontier.append(dep)
        return sorted(out)

    def is_stateful(self, service: str) -> bool:
        svc = self.services.get(service)
        return svc is not None and svc.kind == "stateful"


def catalog_dir() -> Path:
    return Path(str(resources.files("sherlog") / "catalog"))


def catalog_from_dict(raw: dict[str, Any]) -> Catalog:
    services = {
        name: Service(name=name, **{k: v for k, v in (spec or {}).items() if k != "metrics"})
        for name, spec in raw["services"].items()
    }
    return Catalog(
        platform=raw.get("platform", "platform"),
        services=services,
        external=raw.get("external") or {},
        flags=raw.get("flags") or {},
        limits=raw.get("limits") or {},
        runbook_dirs=raw.get("runbook_dirs") or [],
    )


@lru_cache(maxsize=1)
def load_catalog() -> Catalog:
    """The demo platform's catalog (used with the built-in simulator)."""
    return catalog_from_dict(yaml.safe_load((catalog_dir() / "services.yaml").read_text()))
