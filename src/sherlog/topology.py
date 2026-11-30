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
    kind: str
    tier: str
    owner: str
    replicas: int
    depends_on: list[str] = Field(default_factory=list)
    slo: dict[str, float] = Field(default_factory=dict)
    user_facing: bool = False
    revenue_critical: bool = False


class Catalog(BaseModel):
    model_config = ConfigDict(extra="forbid")

    platform: str
    services: dict[str, Service]
    external: dict[str, dict[str, str]]
    flags: dict[str, dict[str, Any]]
    limits: dict[str, Any]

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


@lru_cache(maxsize=1)
def load_catalog() -> Catalog:
    raw = yaml.safe_load((catalog_dir() / "services.yaml").read_text())
    services = {name: Service(name=name, **spec) for name, spec in raw["services"].items()}
    return Catalog(
        platform=raw["platform"],
        services=services,
        external=raw.get("external", {}),
        flags=raw.get("flags", {}),
        limits=raw.get("limits", {}),
    )
