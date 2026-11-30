"""Seeded, deterministic data generator: `sherlog generate-data --seed 42`.

Logs come from simulated request flows through the route trees in `model.ROUTES`
(sharing trace ids across hops) plus background chatter. Metrics are computed
analytically from the same fault functions, so logs and metrics tell one story.
Same seed -> same bytes.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import string
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from sherlog.sim.model import (
    ALL_SERVICES,
    APP_SERVICES,
    BASE_GATEWAY_RPS,
    BASE_HIT_RATE,
    DB_CLIENTS,
    END,
    NO_FAULT,
    ONSET,
    POOL_MAX,
    PROFILES,
    ROUTES,
    Fault,
    Node,
    Route,
)
from sherlog.sim.scenarios import INITIAL_VERSIONS, SCENARIOS, Scenario
from sherlog.timeutil import METRIC_STEP, POST_SECONDS, WINDOW_START, iso

SAMPLED_RPS = 1.8  # requests per second written to logs (metrics model the full 220 rps)
DATA_SERVICES = ("postgres", "redis", "paycore")
WORDS = (
    "boots",
    "linen shirt",
    "espresso",
    "usb-c hub",
    "yoga mat",
    "headphones",
    "kettle",
    "desk lamp",
    "rain jacket",
    "notebook",
    "backpack",
    "sunglasses",
    "candle",
    "socks",
)
USER_AGENTS = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/122.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_3 like Mac OS X) Mobile/15E148",
    "ShopfrontApp/4.12.0 (Android 14; Pixel 8)",
    "ShopfrontApp/4.11.2 (iOS 17.3)",
)
REGIONS = ("us-east-1", "eu-west-2", "ap-south-1")

METRICS_BY_SERVICE: dict[str, tuple[str, ...]] = {}
for _svc in APP_SERVICES:
    _m: tuple[str, ...] = (
        "request_rate",
        "error_rate",
        "latency_p50_ms",
        "latency_p99_ms",
        "cpu_pct",
        "memory_mb",
    )
    if _svc in DB_CLIENTS:
        _m += ("db_pool_in_use",)
    if _svc == "notifications":
        _m += ("queue_depth",)
    if _svc == "api-gateway":
        _m += ("synthetic_probe_success",)
    METRICS_BY_SERVICE[_svc] = _m
METRICS_BY_SERVICE["postgres"] = (
    "request_rate",
    "error_rate",
    "latency_p50_ms",
    "latency_p99_ms",
    "cpu_pct",
    "memory_mb",
    "db_connections",
    "disk_used_pct",
)
METRICS_BY_SERVICE["redis"] = (
    "request_rate",
    "latency_p50_ms",
    "latency_p99_ms",
    "cpu_pct",
    "memory_mb",
    "cache_hit_rate",
)


def diurnal(t: float) -> float:
    """Morning traffic ramp with a little hourly wobble."""
    return 0.65 + 0.45 * (t / END) + 0.05 * math.sin(2 * math.pi * t / 3600)


def _hex(rng: random.Random, bits: int) -> str:
    return f"{rng.getrandbits(bits):0{bits // 4}x}"


class _LogWriter:
    def __init__(self, scenario: Scenario, rng: random.Random) -> None:
        self.s = scenario
        self.rng = rng
        self.lines: list[tuple[float, int, str]] = []
        self.seq = 0
        self.versions = self._version_timeline()

    def _version_timeline(self) -> dict[str, list[tuple[int, str]]]:
        tl = {svc: [(-1, v)] for svc, v in INITIAL_VERSIONS.items()}
        for c in self.s.changes():
            if c.type == "deploy":
                tl[c.service].append((c.t + 30, str(c.details["to_version"])))
        return tl

    def version(self, svc: str, t: float) -> str | None:
        if svc not in self.versions:
            return None
        cur = self.versions[svc][0][1]
        for start, v in self.versions[svc]:
            if t >= start:
                cur = v
        return cur

    def emit(
        self,
        t: float,
        service: str,
        level: str,
        msg: str,
        fields: dict[str, Any],
        trace_id: str | None = None,
    ) -> None:
        f = dict(fields)
        v = self.version(service, t)
        if v is not None:
            f.setdefault("version", v)
        rec = {
            "ts": iso(WINDOW_START + t),
            "service": service,
            "level": level,
            "msg": msg,
            "trace_id": trace_id,
            "fields": f,
        }
        self.seq += 1
        self.lines.append((t, self.seq, json.dumps(rec, separators=(",", ":"))))

    def emit_simple(
        self, t: float, service: str, level: str, msg: str, fields: dict[str, Any]
    ) -> None:
        self.emit(t, service, level, msg, fields)

    # -- request flows -----------------------------------------------------
    def request(self, t: float, route: Route, faults: dict[str, Fault], hit: float) -> None:
        rng = self.rng
        tid = _hex(rng, 64)
        ctx = {
            "sku": rng.randint(1000, 9999),
            "uid": rng.randint(10000, 99999),
            "order": f"ord_{_hex(rng, 32)}",
            "q": rng.choice(WORDS),
        }
        failed, lat, _ = self._sim(route.root, t, faults, hit, tid, ctx, depth=0)
        status = rng.choice((200, 200, 200, 200, 304)) if not failed else rng.choice((502, 503))
        if route.name == "checkout" and not failed:
            status = 201
        path = {
            "search": f"/api/search?q={str(ctx['q']).replace(' ', '+')}",
            "products": f"/api/products/{ctx['sku']}",
            "account": "/api/session",
            "checkout": "/api/checkout",
        }[route.name]
        ms = round(lat)
        self.emit(
            t + lat / 1000,
            "api-gateway",
            "ERROR" if status >= 500 else "INFO",
            f"{route.method} {path} {status} {ms}ms",
            {
                "method": route.method,
                "status": status,
                "duration_ms": ms,
                "client_ip": f"203.0.113.{rng.randint(1, 254)}",
                "user_agent": rng.choice(USER_AGENTS),
                "route": route.name,
            },
            tid,
        )

    def _sim(
        self,
        node: Node,
        t: float,
        faults: dict[str, Fault],
        hit: float,
        tid: str,
        ctx: dict[str, Any],
        depth: int,
    ) -> tuple[bool, float, str]:
        rng = self.rng
        svc = node.service
        f = faults.get(svc, NO_FAULT)
        prof = PROFILES[svc]
        lat = prof.p50 * f.lat * rng.lognormvariate(0, 0.35)
        child_fail: tuple[str, str] | None = None
        for child, weight in node.children:
            if weight == "miss":
                if rng.random() >= 1 - hit:
                    continue
                if svc in ("search", "inventory"):
                    key = f"q:{ctx['q']}" if svc == "search" else f"sku:{ctx['sku']}"
                    self.emit(
                        t + lat / 2000,
                        svc,
                        "INFO",
                        f"cache miss for key {key}, loading from postgres",
                        {},
                        tid,
                    )
            cf, cl, reason = self._sim(child, t, faults, hit, tid, ctx, depth + 1)
            lat += cl
            if cf and child_fail is None:
                child_fail = (child.service, reason)
        own_fail = rng.random() < prof.base_err + f.err
        epoch = WINDOW_START + t
        if svc in DATA_SERVICES:
            if own_fail:
                if f.client_message is not None:
                    return True, lat, f.client_message(rng, epoch)[1]
                return True, lat, "connection reset by peer"
            if child_fail:
                return True, lat, child_fail[1]
            if svc == "paycore" and depth > 0:
                pass
            return False, lat, ""
        if svc == "api-gateway":
            return own_fail or child_fail is not None, lat, ""
        ts = t + lat / 1000
        ms = round(lat)
        if own_fail:
            if f.message is not None:
                level, text, fields = f.message(rng, epoch)
            else:
                level, text, fields = (
                    "ERROR",
                    f"deadline exceeded after {ms}ms waiting for handler",
                    {},
                )
            self.emit(ts, svc, level, text, fields, tid)
            return True, lat, text
        if child_fail is not None:
            dep, reason = child_fail
            if dep in DATA_SERVICES:
                text = f"{dep} call failed: {reason}"
            else:
                text = f"upstream {dep} returned 503"
            self.emit(ts, svc, "ERROR", text, {"upstream": dep}, tid)
            return True, lat, text
        self.emit(
            ts, svc, "INFO", self._ok_message(svc, node.op, ctx, ms), {"duration_ms": ms}, tid
        )
        return False, lat, ""

    def _ok_message(self, svc: str, op: str, ctx: dict[str, Any], ms: int) -> str:
        rng = self.rng
        if svc == "search":
            return f'search q="{ctx["q"]}" hits={rng.randint(0, 240)} in {ms}ms'
        if svc == "inventory" and op == "reserve":
            return f"reserved {rng.randint(1, 4)} of sku {ctx['sku']} for order {ctx['order']} in {ms}ms"
        if svc == "inventory":
            return f"get sku {ctx['sku']} stock={rng.randint(0, 500)} in {ms}ms"
        if svc == "auth":
            return f"session validated for user {ctx['uid']} in {ms}ms"
        if svc == "checkout":
            return (
                f"order {ctx['order']} placed total={rng.uniform(8, 400):.2f} "
                f"items={rng.randint(1, 6)} in {ms}ms"
            )
        if svc == "payments":
            return f"paycore charge ok id=ch_{_hex(rng, 48)} in {ms}ms"
        return f"{op} ok in {ms}ms"

    # -- background chatter --------------------------------------------------
    def background(self, t: int) -> None:
        rng, e, s = self.rng, self.emit_simple, self.s
        if t % 20 == 7:
            e(
                t + rng.random(),
                "auth",
                "WARN",
                f"deprecated token format from client app_version=4.{rng.randint(8, 10)}.{rng.randint(0, 9)}",
                {},
            )
        if t % 30 == 3:  # always-present scary-looking error, harmless
            e(
                t + rng.random(),
                "checkout",
                "ERROR",
                "failed to flush metrics to statsd at 10.0.3.17:8125: connection refused",
                {},
            )
        if t % 90 == 41:
            e(
                t + rng.random(),
                "search",
                "WARN",
                f"GC pause exceeded 200ms (pause={rng.randint(201, 290)}ms)",
                {},
            )
        if t % 1800 == 600:
            e(t + 0.1, "inventory", "INFO", "reindex job started", {"job": "reindex"})
            e(
                t + 95 + rng.random() * 20,
                "inventory",
                "INFO",
                f"reindex job completed in {rng.randint(95, 115)}s, {rng.randint(48000, 52000)} skus",
                {"job": "reindex"},
            )
        if t % 300 == 150:
            e(
                t + rng.random(),
                "postgres",
                "INFO",
                f"checkpoint complete: wrote {rng.randint(800, 4000)} buffers ({rng.uniform(0.5, 3):.1f}%)",
                {},
            )
        if t % 600 == 420:
            table = rng.choice(("orders", "user_events", "sessions", "inventory_items"))
            e(
                t + rng.random(),
                "postgres",
                "INFO",
                f'automatic vacuum of table "shop.public.{table}"',
                {},
            )
        if rng.random() < 0.004:
            e(
                t + rng.random(),
                "postgres",
                "WARN",
                f"duration: {rng.uniform(1000, 1600):.3f} ms  statement: SELECT * FROM orders "
                f"WHERE created_at > now() - interval '30 days'",
                {},
            )
        if t % 60 == 30:
            e(
                t + rng.random(),
                "redis",
                "INFO",
                f"DB 0: {rng.randint(1_180_000, 1_220_000)} keys ({rng.randint(400_000, 420_000)} volatile)",
                {},
            )
        if not s.suppress("notifications", t):
            k = int(0.6 + rng.random())
            for _ in range(k):
                e(
                    t + rng.random(),
                    "notifications",
                    "INFO",
                    f"processed message msg-{_hex(rng, 24)} type="
                    f"{rng.choice(('order_confirmation', 'shipping_update', 'password_reset'))} "
                    f"in {rng.randint(8, 60)}ms",
                    {},
                )
            if rng.random() < 0.002:
                e(
                    t + rng.random(),
                    "notifications",
                    "WARN",
                    f"smtp relay slow response {rng.randint(900, 3000)}ms",
                    {},
                )
        if rng.random() < 0.01:
            e(
                t + rng.random(),
                "api-gateway",
                "WARN",
                f"rate limit nearing threshold for client 203.0.113.{rng.randint(1, 254)} (85%)",
                {},
            )
        if t % 300 == 77:  # secrets / PII that intake must redact
            email = f"{rng.choice(('jane.doe', 'sam.lee', 'a.kumar', 'mo.reyes'))}@example.com"
            jwt = (
                "eyJhbGciOiJIUzI1NiJ9."
                + "".join(rng.choices(string.ascii_letters, k=36))
                + "."
                + _hex(rng, 64)
            )
            e(
                t + rng.random(),
                "auth",
                "WARN",
                f"token refresh failed for {email}: invalid_grant (Authorization: Bearer {jwt})",
                {},
            )
        if t % 1200 == 500:
            key = "sk_live_" + "".join(rng.choices(string.ascii_letters + string.digits, k=24))
            e(
                t + rng.random(),
                "payments",
                "WARN",
                f"paycore sandbox fallback configured with api_key={key}",
                {},
            )
        if t % 60 == 15:
            bad = s.failing_region(t)
            for region in REGIONS:
                if region == bad:
                    e(
                        t + rng.random(),
                        "synthetics",
                        "WARN",
                        f"probe {region} checkout-flow FAILED: dns resolution timeout for shop.example.com "
                        f"(resolver 10.20.0.2, probe host synth-{region}-03)",
                        {"region": region},
                    )
                elif rng.random() < 0.01:
                    e(
                        t + rng.random(),
                        "synthetics",
                        "WARN",
                        f"probe {region} checkout-flow FAILED: timeout after 10000ms",
                        {"region": region},
                    )
                else:
                    e(
                        t + rng.random(),
                        "synthetics",
                        "INFO",
                        f"probe {region} checkout-flow OK in {rng.randint(400, 900)}ms",
                        {"region": region},
                    )

    def change_logs(self) -> None:
        rng = self.rng
        for c in self.s.changes():
            if c.type == "deploy":
                v = c.details["to_version"]
                self.emit(
                    c.t,
                    c.service,
                    "INFO",
                    f"rolling update started version={v}",
                    {"change_id": c.id},
                )
                for i in range(3):
                    self.emit(
                        c.t + 10 + 8 * i,
                        c.service,
                        "INFO",
                        f"pod {c.service}-{_hex(rng, 20)} ready version={v}",
                        {"change_id": c.id},
                    )
            elif c.type == "config":
                self.emit(
                    c.t + 5,
                    c.service,
                    "INFO",
                    f"config reloaded: {c.details['key']} changed",
                    {"change_id": c.id},
                )
            elif c.type == "flag":
                d = c.details
                self.emit(
                    c.t + 2,
                    c.service,
                    "INFO",
                    f"feature flag {d['flag']} changed {d['old']} -> {d['new']}".lower(),
                    {"change_id": c.id},
                )

    def sorted_lines(self) -> Iterable[str]:
        self.lines.sort(key=lambda x: (x[0], x[1]))
        return (line for _, _, line in self.lines)


def generate_logs(s: Scenario, rng: random.Random) -> list[str]:
    w = _LogWriter(s, rng)
    w.change_logs()
    routes = ROUTES
    weights = [r.share for r in routes]
    for t in range(END):
        faults = {svc: s.fault(svc, t, False) for svc in (*ALL_SERVICES, "paycore")}
        hit = s.hit_rate(t, False)
        rate = SAMPLED_RPS * diurnal(t)
        n = int(rate) + (1 if rng.random() < rate - int(rate) else 0)
        for _ in range(n):
            route = rng.choices(routes, weights)[0]
            w.request(t + rng.random(), route, faults, hit)
        w.background(t)
        s.extra_logs(t, rng, w.emit_simple)
    return list(w.sorted_lines())


# ------------------------------------------------------------------ metrics
def _walk(
    node: Node, rate: float, faults: dict[str, Fault], hit: float, acc: dict[str, list[float]]
) -> tuple[float, float, float]:
    f = faults.get(node.service, NO_FAULT)
    prof = PROFILES[node.service]
    surv = 1 - min(1.0, prof.base_err + f.err)
    lat, blat = prof.p50 * f.lat, prof.p50
    for child, weight in node.children:
        wt = 1.0 if weight == "always" else 1 - hit
        bw = 1.0 if weight == "always" else 1 - BASE_HIT_RATE
        pc, cl, cbl = _walk(child, rate * wt, faults, hit, acc)
        surv *= 1 - wt * pc
        lat += wt * cl
        blat += bw * cbl
    p = 1 - surv
    a = acc.setdefault(node.service, [0.0, 0.0, 0.0, 0.0])
    a[0] += rate
    a[1] += rate * p
    a[2] += rate * lat
    a[3] += rate * blat
    return p, lat, blat


def metrics_at(
    s: Scenario, t: float, recovered: bool, rng: random.Random
) -> dict[str, dict[str, float]]:
    faults = {svc: s.fault(svc, t, recovered) for svc in (*ALL_SERVICES, "paycore")}
    hit = s.hit_rate(t, recovered)
    gw = BASE_GATEWAY_RPS * diurnal(t) * (1 + rng.gauss(0, 0.02))
    acc: dict[str, list[float]] = {}
    for r in ROUTES:
        _walk(r.root, gw * r.share, faults, hit, acc)
    out: dict[str, dict[str, float]] = {}
    pg_ratio = acc["postgres"][2] / acc["postgres"][3]
    for svc in ALL_SERVICES:
        prof = PROFILES[svc]
        m: dict[str, float] = {}
        if svc in acc:
            rate, fails, lat, blat = acc[svc]
            ratio = lat / blat if blat else 1.0
            mult = {"postgres": 4.0, "redis": 2.0}.get(svc, 1.0)
            m["request_rate"] = rate * mult
            m["error_rate"] = fails / rate if rate else 0.0
        else:  # notifications: async consumer fed by checkout
            ratio = 1.0
            m["request_rate"] = acc["checkout"][0] * 0.9 + 0.4
            m["error_rate"] = 0.001
        m["error_rate"] = min(1.0, max(0.0, m["error_rate"] + rng.gauss(0, 0.0004)))
        noise = 1 + rng.gauss(0, 0.04)
        m["latency_p50_ms"] = prof.p50 * ratio * noise
        m["latency_p99_ms"] = prof.p99 * ratio**1.05 * (1 + rng.gauss(0, 0.06))
        m["cpu_pct"] = min(
            99.0,
            prof.cpu * (0.7 + 0.3 * diurnal(t)) * (1 + 0.12 * min(ratio - 1, 4))
            + rng.gauss(0, 1.2),
        )
        m["memory_mb"] = prof.mem + rng.gauss(0, prof.mem * 0.008)
        if svc in DB_CLIENTS:
            m["db_pool_in_use"] = min(
                float(POOL_MAX), 5 + 4 * diurnal(t) * pg_ratio + rng.gauss(0, 0.8)
            )
        if svc == "notifications":
            m["queue_depth"] = max(0.0, 25 + rng.gauss(0, 5))
        if svc == "api-gateway":
            m["synthetic_probe_success"] = 1.0 if rng.random() > 0.003 else 0.6667
        if svc == "postgres":
            m["db_connections"] = 12 + 6 * (5 + 4 * diurnal(t) * pg_ratio) + rng.gauss(0, 2)
            m["disk_used_pct"] = 61 + 0.3 * t / END
        if svc == "redis":
            m["cache_hit_rate"] = min(1.0, max(0.0, hit + rng.gauss(0, 0.003)))
        out[svc] = m
    for svc in ALL_SERVICES:
        s.adjust(svc, t, out[svc], recovered, rng)
    return {
        svc: {k: round(out[svc][k], 4) for k in METRICS_BY_SERVICE[svc]} for svc in ALL_SERVICES
    }


def _series(
    s: Scenario, start: int, stop: int, recovered: bool, rng: random.Random
) -> dict[str, Any]:
    series: dict[str, dict[str, list[float]]] = {
        svc: {k: [] for k in METRICS_BY_SERVICE[svc]} for svc in ALL_SERVICES
    }
    for t in range(start, stop, METRIC_STEP):
        snap = metrics_at(s, t, recovered, rng)
        for svc, vals in snap.items():
            for k, v in vals.items():
                series[svc][k].append(v)
    return {"start": iso(WINDOW_START + start), "step": METRIC_STEP, "series": series}


def _alert(s: Scenario, metrics: dict[str, Any]) -> dict[str, Any]:
    a = s.alert
    t = ONSET + a.delay
    idx = t // METRIC_STEP
    # alert evaluates a 1-minute average, like a Prometheus `avg_over_time`
    vals = metrics["series"][a.service][a.metric][idx - 5 : idx + 1]
    value = sum(vals) / len(vals)
    ok = value > a.threshold if a.op == ">" else value < a.threshold
    if not ok:
        raise RuntimeError(
            f"{s.id}: alert {a.name} would not fire (value={value}, threshold={a.threshold})"
        )
    fid = hashlib.sha256(f"{a.name}|{a.service}|{a.metric}".encode()).hexdigest()[:10]
    return {
        "id": f"ALR-{s.number:02d}-{fid[:6]}",
        "fingerprint": fid,
        "name": a.name,
        "status": "firing",
        "source": a.source,
        "service": a.service,
        "metric": a.metric,
        "op": a.op,
        "threshold": a.threshold,
        "value": round(value, 4),
        "fired_at": iso(WINDOW_START + t),
        "summary": a.summary,
        "labels": {"env": "prod", "platform": "shopfront", "team": "on-call"},
        "data_until": iso(WINDOW_START + END),
        "scenario": s.id,
    }


def _dump(path: Path, obj: Any) -> None:
    path.write_text(json.dumps(obj, indent=1, sort_keys=True) + "\n")


def generate_scenario(s: Scenario, out_root: Path, seed: int) -> dict[str, Any]:
    out = out_root / s.id
    out.mkdir(parents=True, exist_ok=True)
    base = f"{seed}:{s.id}"
    logs = generate_logs(s, random.Random(base + ":logs"))
    (out / "logs.jsonl").write_text("\n".join(logs) + "\n")
    metrics = _series(s, 0, END, False, random.Random(base + ":metrics"))
    _dump(out / "metrics.json", metrics)
    _dump(
        out / "recovered_metrics.json",
        _series(s, END, END + POST_SECONDS, True, random.Random(base + ":recovered")),
    )
    _dump(
        out / "degraded_metrics.json",
        _series(s, END, END + POST_SECONDS, False, random.Random(base + ":degraded")),
    )
    changes = [
        {
            "id": c.id,
            "ts": iso(WINDOW_START + c.t),
            "type": c.type,
            "service": c.service,
            "summary": c.summary,
            "author": c.author,
            "details": c.details,
        }
        for c in s.changes()
    ]
    _dump(out / "changes.json", changes)
    alert = _alert(s, metrics)
    _dump(out / "alert.json", alert)
    _dump(out / "ground_truth.json", s.truth())
    manifest = {
        "scenario": s.id,
        "title": s.title,
        "seed": seed,
        "log_lines": len(logs),
        "window": {"start": iso(WINDOW_START), "end": iso(WINDOW_START + END)},
    }
    _dump(out / "manifest.json", manifest)
    return manifest


def _generate_one(args: tuple[str, str, int]) -> dict[str, Any]:
    from sherlog.sim.scenarios import get_scenario

    sid, root, seed = args
    return generate_scenario(get_scenario(sid), Path(root), seed)


def generate_all(
    out_root: Path, seed: int = 42, only: list[str] | None = None, workers: int | None = None
) -> list[dict[str, Any]]:
    """Generate every scenario. Each scenario has its own RNG streams, so running them in
    parallel processes does not change a single byte of output."""
    from concurrent.futures import ProcessPoolExecutor

    out_root.mkdir(parents=True, exist_ok=True)
    jobs = [(s.id, str(out_root), seed) for s in SCENARIOS if not only or s.id in only]
    if workers == 1 or len(jobs) == 1:
        return [_generate_one(j) for j in jobs]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(_generate_one, jobs))
