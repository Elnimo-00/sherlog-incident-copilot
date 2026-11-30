"""Shared building blocks for the platform simulator: faults, request routes, service profiles."""

from __future__ import annotations

import random
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sherlog.timeutil import WINDOW_SECONDS

# (rng, absolute epoch seconds) -> (level, message, extra fields)
MessageFn = Callable[[random.Random, float], tuple[str, str, dict[str, Any]]]

ONSET = 19800  # 11:30:00, seconds after window start; scenarios key their faults off this
END = WINDOW_SECONDS


@dataclass
class Fault:
    """Effect of a scenario on one service at one instant."""

    err: float = 0.0  # extra probability that a call handled by this service fails
    lat: float = 1.0  # latency multiplier for work done in this service
    message: MessageFn | None = None  # what the failing service logs
    client_message: MessageFn | None = None  # what callers log when this (data/external) node fails


NO_FAULT = Fault()


@dataclass(frozen=True)
class Node:
    service: str
    op: str
    # (child, weight) with weight "always" or "miss" (called on a cache miss only)
    children: tuple[tuple[Node, str], ...] = ()


@dataclass(frozen=True)
class Route:
    name: str
    share: float
    method: str
    path: str
    root: Node


def _n(service: str, op: str, *children: tuple[Node, str]) -> Node:
    return Node(service, op, tuple(children))


PG = _n("postgres", "query")
REDIS = _n("redis", "get")
PAYCORE = _n("paycore", "charge")

ROUTES: tuple[Route, ...] = (
    Route(
        "search",
        0.35,
        "GET",
        "/api/search",
        _n(
            "api-gateway",
            "proxy",
            (_n("search", "search", (REDIS, "always"), (PG, "miss")), "always"),
        ),
    ),
    Route(
        "products",
        0.25,
        "GET",
        "/api/products",
        _n(
            "api-gateway",
            "proxy",
            (_n("inventory", "get_sku", (REDIS, "always"), (PG, "miss")), "always"),
        ),
    ),
    Route(
        "account",
        0.25,
        "POST",
        "/api/session",
        _n(
            "api-gateway",
            "proxy",
            (_n("auth", "validate", (REDIS, "always"), (PG, "always")), "always"),
        ),
    ),
    Route(
        "checkout",
        0.15,
        "POST",
        "/api/checkout",
        _n(
            "api-gateway",
            "proxy",
            (_n("auth", "validate", (REDIS, "always"), (PG, "always")), "always"),
            (
                _n(
                    "checkout",
                    "place_order",
                    (_n("inventory", "reserve", (PG, "always")), "always"),
                    (_n("payments", "charge", (PAYCORE, "always"), (PG, "always")), "always"),
                    (PG, "always"),
                ),
                "always",
            ),
        ),
    ),
)

LOGGED_SERVICES = ("api-gateway", "auth", "checkout", "payments", "inventory", "search")
APP_SERVICES = (*LOGGED_SERVICES, "notifications")
ALL_SERVICES = (*APP_SERVICES, "postgres", "redis")
DB_CLIENTS = ("auth", "checkout", "payments", "inventory", "search", "notifications")
POOL_MAX = 50


@dataclass(frozen=True)
class Profile:
    p50: float
    p99: float
    cpu: float
    mem: float
    base_err: float = 0.0015


PROFILES: dict[str, Profile] = {
    "api-gateway": Profile(p50=45, p99=350, cpu=38, mem=640),
    "auth": Profile(p50=12, p99=120, cpu=30, mem=420),
    "checkout": Profile(p50=110, p99=450, cpu=42, mem=780),
    "payments": Profile(p50=180, p99=600, cpu=25, mem=510),
    "inventory": Profile(p50=18, p99=150, cpu=33, mem=560),
    "search": Profile(p50=40, p99=300, cpu=45, mem=900),
    "notifications": Profile(p50=22, p99=80, cpu=20, mem=380),
    "postgres": Profile(p50=3, p99=25, cpu=34, mem=6100, base_err=0.0002),
    "redis": Profile(p50=0.4, p99=2, cpu=18, mem=3100, base_err=0.0),
    "paycore": Profile(p50=160, p99=520, cpu=0, mem=0, base_err=0.0005),
}

BASE_GATEWAY_RPS = 220.0
BASE_HIT_RATE = 0.94


def ramp(t: float, start: float, seconds: float) -> float:
    """0 before start, linear to 1 over `seconds`, then 1."""
    if t <= start:
        return 0.0
    if seconds <= 0:
        return 1.0
    return min(1.0, (t - start) / seconds)


@dataclass
class Change:
    id: str
    t: int  # seconds after window start
    type: str  # deploy | config | flag | ops
    service: str
    summary: str
    author: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AlertSpec:
    name: str
    service: str
    metric: str
    op: str  # ">" or "<"
    threshold: float
    delay: int = 360  # seconds after ONSET that the alert fires
    summary: str = ""
    source: str = "prometheus"
