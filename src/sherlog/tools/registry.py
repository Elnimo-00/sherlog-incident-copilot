"""Read-only investigation tools, scoped to one incident's scenario.

Every call is validated against a Pydantic argument model, cached on its canonical
arguments, traced, budgeted, and assigned an evidence ID (E-001, E-002, ...) that later
steps cite. Results are summaries (counts, templates, stats, a few samples), never raw dumps.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from sherlog.engine.budget import Budget
from sherlog.engine.tracing import Tracer
from sherlog.llm.base import ToolSpec
from sherlog.llm.structured import inline_refs
from sherlog.safety.untrusted import wrap_lines
from sherlog.timeutil import iso, parse_ts, short
from sherlog.tools.anomaly import (
    level_shift,
    mean_std,
    rolling_onsets,
    trend_change,
    zscore_onsets,
)
from sherlog.tools.bm25 import BM25, load_runbooks
from sherlog.tools.drain import WILDCARD, Drain, mask
from sherlog.tools.store import LogLine, ScenarioStore
from sherlog.topology import Catalog, catalog_dir

Level = Literal["DEBUG", "INFO", "WARN", "ERROR"]
MAX_SAMPLE_CHARS = 400


class ToolArgError(ValueError):
    pass


class _Args(BaseModel):
    model_config = ConfigDict(extra="forbid")


class SearchLogsArgs(_Args):
    service: str | None = Field(None, description="Service name, or omit for all services")
    query: str | None = Field(None, description="Case-insensitive substring to match")
    regex: str | None = Field(
        None, max_length=200, description="Python regex (alternative to query)"
    )
    start: str = Field(description="ISO-8601 start time (UTC)")
    end: str = Field(description="ISO-8601 end time (UTC)")
    level: Level | None = None
    limit: int = Field(5, ge=1, le=20, description="Max sample lines returned")

    @model_validator(mode="after")
    def _one_matcher(self) -> SearchLogsArgs:
        if self.query and self.regex:
            raise ValueError("pass either query or regex, not both")
        return self


class TopPatternsArgs(_Args):
    service: str
    start: str
    end: str
    baseline_start: str | None = Field(
        None, description="Defaults to an equal-length window ending 1h before start"
    )
    baseline_end: str | None = None
    level: Level | None = None
    limit: int = Field(12, ge=1, le=30)


class GetMetricArgs(_Args):
    service: str
    metric: str
    start: str
    end: str
    step: int | None = Field(None, ge=10, description="Seconds per point; default fits ~60 points")


class FindAnomaliesArgs(_Args):
    service: str
    metric: str
    start: str | None = Field(None, description="Defaults to the start of the data window")
    end: str | None = None


class CompareWindowsArgs(_Args):
    service: str
    metric: str | None = None
    log_template: str | None = Field(
        None, description="Template from top_log_patterns, <*> = wildcard"
    )
    incident_start: str
    incident_end: str
    baseline_start: str
    baseline_end: str

    @model_validator(mode="after")
    def _one_target(self) -> CompareWindowsArgs:
        if bool(self.metric) == bool(self.log_template):
            raise ValueError("pass exactly one of metric or log_template")
        return self


class GetChangesArgs(_Args):
    start: str | None = None
    end: str | None = None
    service: str | None = None


class ServiceGraphArgs(_Args):
    service: str


class SearchRunbooksArgs(_Args):
    query: str = Field(min_length=2, max_length=300)
    k: int = Field(3, ge=1, le=5)


class ToolEvidence(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    tool: str
    args: dict[str, Any]
    start: str | None = None
    end: str | None = None
    summary: str
    cached: bool = False


DESCRIPTIONS = {
    "search_logs": (
        "Count log lines matching a substring/regex in a time window. Returns totals, per-level "
        "counts, first/last seen and a few sample lines (never a raw dump)."
    ),
    "top_log_patterns": (
        "Mine log templates (Drain) for a service in an incident window and compare with a "
        "baseline window: which templates are NEW, SURGING, DROPPED or steady. Main tool for "
        "logs too large to read."
    ),
    "get_metric": "Downsampled metric series plus summary stats (min/max/mean/p95/last).",
    "find_anomalies": (
        "Detect anomaly onsets (sustained z-score vs baseline), the best level shift and the "
        "start of a slow trend (e.g. memory leak) in a metric."
    ),
    "compare_windows": (
        "Compare a metric or a log template between an incident and a baseline window."
    ),
    "get_changes": "Deploys, config changes, feature-flag flips and ops actions in a time range.",
    "get_service_graph": (
        "Dependencies (downstream), callers (upstream), kind and SLOs of a service."
    ),
    "search_runbooks": "BM25 search over the team's runbooks.",
}


class ToolRegistry:
    def __init__(
        self,
        store: ScenarioStore,
        catalog: Catalog,
        tracer: Tracer,
        budget: Budget,
        next_evidence: int = 1,
    ) -> None:
        self.store = store
        self.catalog = catalog
        self.tracer = tracer
        self.budget = budget
        self.evidence: list[ToolEvidence] = []
        self.next_id = next_evidence
        self.cache: dict[str, tuple[ToolEvidence, dict[str, Any]]] = {}
        self.cache_hits = 0
        self._bm25: BM25 | None = None
        self._impl: dict[
            str,
            tuple[type[_Args], Callable[[Any], tuple[dict[str, Any], str, str | None, str | None]]],
        ] = {
            "search_logs": (SearchLogsArgs, self._search_logs),
            "top_log_patterns": (TopPatternsArgs, self._top_patterns),
            "get_metric": (GetMetricArgs, self._get_metric),
            "find_anomalies": (FindAnomaliesArgs, self._find_anomalies),
            "compare_windows": (CompareWindowsArgs, self._compare_windows),
            "get_changes": (GetChangesArgs, self._get_changes),
            "get_service_graph": (ServiceGraphArgs, self._service_graph),
            "search_runbooks": (SearchRunbooksArgs, self._search_runbooks),
        }

    # -- public --------------------------------------------------------------
    def specs(self) -> list[ToolSpec]:
        return [
            ToolSpec(
                name=n,
                description=DESCRIPTIONS[n],
                input_schema=inline_refs(model.model_json_schema()),
            )
            for n, (model, _) in self._impl.items()
        ]

    def handlers(self) -> dict[str, tuple[ToolSpec, Callable[[dict[str, Any]], Any]]]:
        def bind(name: str) -> Callable[[dict[str, Any]], Any]:
            return lambda args: self.call(name, args)

        return {s.name: (s, bind(s.name)) for s in self.specs()}

    def call(self, name: str, raw_args: dict[str, Any]) -> dict[str, Any]:
        """Run a tool. Bad arguments raise ToolArgError (returned to the model as is_error)."""
        if name not in self._impl:
            raise ToolArgError(f"unknown tool {name!r}")
        model, fn = self._impl[name]
        try:
            args = model.model_validate(raw_args)
        except ValidationError as err:
            msg = "; ".join(
                f"{'.'.join(map(str, e['loc'])) or 'args'}: {e['msg']}" for e in err.errors()
            )
            raise ToolArgError(f"invalid arguments for {name}: {msg}") from None
        canon = args.model_dump(exclude_none=True)
        key = name + json.dumps(canon, sort_keys=True)
        with self.tracer.span("tool", name, args=canon) as span:
            if key in self.cache:
                ev, result = self.cache[key]
                self.cache_hits += 1
                span.set(cached=True, evidence_id=ev.id, summary=ev.summary)
                return {**result, "cached": True}
            self.budget.charge_tool()
            try:
                result, summary, start, end = fn(args)
            except (KeyError, ValueError, re.error) as err:
                span.set(status="error", error=str(err))
                raise ToolArgError(f"{name}: {err}") from None
            ev = ToolEvidence(
                id=f"E-{self.next_id:03d}",
                tool=name,
                args=canon,
                start=start,
                end=end,
                summary=summary,
            )
            self.next_id += 1
            self.evidence.append(ev)
            result = {"evidence_id": ev.id, "summary": summary, **result}
            self.cache[key] = (ev, result)
            span.set(cached=False, evidence_id=ev.id, summary=summary, result=result)
            return result

    # -- helpers ---------------------------------------------------------------
    def _window(self, start: str | None, end: str | None) -> tuple[float, float]:
        lo, hi = self.store.window_start, self.store.data_until
        try:
            s = parse_ts(start) if start else lo
            e = parse_ts(end) if end else hi
        except ValueError as err:
            raise ValueError(
                f"bad timestamp ({err}); use ISO-8601 like 2026-03-14T11:30:00Z"
            ) from None
        s, e = max(s, lo), min(e, hi)
        if e <= s:
            raise ValueError(f"empty time range; data covers {iso(lo)} .. {iso(hi)}")
        return s, e

    def _service(self, name: str | None, logs: bool = False) -> None:
        if name is None:
            return
        known = set(self.catalog.services) | (
            set(self.store.services_with_logs()) if logs else set()
        )
        if name not in known:
            raise ValueError(f"unknown service {name!r}; known: {sorted(known)}")

    @staticmethod
    def _sample(line: LogLine) -> dict[str, Any]:
        d = line.public()
        if len(d["msg"]) > MAX_SAMPLE_CHARS:
            d["msg"] = d["msg"][:MAX_SAMPLE_CHARS] + "..."
        return d

    # -- tools -----------------------------------------------------------------
    def _search_logs(self, a: SearchLogsArgs) -> tuple[dict[str, Any], str, str, str]:
        self._service(a.service, logs=True)
        s, e = self._window(a.start, a.end)
        lines = self.store.log_slice(a.service, s, e)
        if a.level:
            lines = [ln for ln in lines if ln.level == a.level]
        if a.regex:
            rx = re.compile(a.regex, re.IGNORECASE)
            hits = [ln for ln in lines if rx.search(ln.text)]
        elif a.query:
            q = a.query.lower()
            hits = [ln for ln in lines if q in ln.text.lower()]
        else:
            hits = lines
        step = max(1, len(hits) // a.limit) if hits else 1
        samples = [self._sample(ln) for ln in hits[::step][: a.limit]]
        buckets = 6
        width = (e - s) / buckets
        hist = [0] * buckets
        for ln in hits:
            hist[min(buckets - 1, int((ln.epoch - s) / width))] += 1
        result = {
            "service": a.service or "*",
            "window": [iso(s), iso(e)],
            "total_matches": len(hits),
            "scanned_lines": len(lines),
            "by_level": dict(Counter(ln.level for ln in hits)),
            "by_service": dict(Counter(ln.service for ln in hits)) if not a.service else None,
            "first_seen": hits[0].ts if hits else None,
            "last_seen": hits[-1].ts if hits else None,
            "histogram": {"bucket_seconds": round(width), "counts": hist},
            "samples": wrap_lines(samples),
        }
        what = a.query or a.regex or "all lines"
        first = f", first {short(hits[0].epoch)}" if hits else ""
        summary = (
            f"{len(hits)} lines matching {what!r} in {a.service or 'all services'} "
            f"{short(s)}-{short(e)}{first}"
        )
        return result, summary, iso(s), iso(e)

    def _top_patterns(self, a: TopPatternsArgs) -> tuple[dict[str, Any], str, str, str]:
        self._service(a.service, logs=True)
        s, e = self._window(a.start, a.end)
        if a.baseline_start or a.baseline_end:
            bs, be = self._window(a.baseline_start, a.baseline_end)
        else:
            dur = e - s
            ws = self.store.window_start
            be = max(ws + 30, s - min(3600, (s - ws) / 2))
            bs = max(self.store.window_start, be - dur)
        inc = self.store.log_slice(a.service, s, e)
        base = self.store.log_slice(a.service, bs, be)
        if a.level:
            inc = [ln for ln in inc if ln.level == a.level]
            base = [ln for ln in base if ln.level == a.level]
        drain = Drain()
        all_lines = base + inc
        for i, ln in enumerate(all_lines):
            drain.add(ln.msg, i)
        nb = len(base)
        inc_hours, base_hours = (e - s) / 3600, max((be - bs) / 3600, 1e-6)
        rows: list[dict[str, Any]] = []
        for c in drain.clusters:
            bi = [m for m in c.members if m < nb]
            ii = [m for m in c.members if m >= nb]
            ic, bc = len(ii), len(bi)
            ir, br = ic / inc_hours, bc / base_hours
            ratio = (ir + 0.5) / (br + 0.5)
            members = ii or bi
            levels = Counter(all_lines[m].level for m in members)
            level = levels.most_common(1)[0][0]
            # a WARN/ERROR template absent from the baseline is NEW from its first occurrence
            # (e.g. a single "FLUSHALL executed"); INFO noise needs at least 3 lines
            if bc == 0 and (ic >= 3 or (ic >= 1 and level in ("WARN", "ERROR"))):
                status = "NEW"
            elif ratio >= 3 and ic >= 5:
                status = "SURGING"
            elif bc >= 10 and ir <= 0.2 * br:
                status = "DROPPED"
            else:
                status = "steady"
            row: dict[str, Any] = {
                "template": c.template,
                "level": level,
                "incident_count": ic,
                "baseline_count": bc,
                "rate_ratio": round(ratio, 2),
                "status": status,
                "first_seen": all_lines[ii[0]].ts if ii else None,
                "last_seen": all_lines[ii[-1]].ts if ii else None,
                "_sample": self._sample(all_lines[members[0]]),
                "_score": ic * math.log2(ratio)
                if status in ("NEW", "SURGING")
                else (bc / base_hours * inc_hours if status == "DROPPED" else 0.0),
            }
            rows.append(row)
        changed = sorted(
            (r for r in rows if r["status"] != "steady"), key=lambda r: -float(r["_score"])
        )
        steady = sorted(
            (r for r in rows if r["status"] == "steady"), key=lambda r: -int(r["incident_count"])
        )
        top_changed, top_steady = changed[: a.limit], steady[:4]
        samples = [r.pop("_sample") for r in (*top_changed, *top_steady)]
        for r in rows:
            r.pop("_score", None)
            r.pop("_sample", None)
        result = {
            "service": a.service,
            "incident_window": [iso(s), iso(e)],
            "baseline_window": [iso(bs), iso(be)],
            "lines": {"incident": len(inc), "baseline": nb},
            "templates_total": len(drain.clusters),
            "changed": top_changed,
            "steady_top": top_steady,
            "samples": wrap_lines(samples),
        }
        new = [r for r in changed if r["status"] in ("NEW", "SURGING")]
        lead = (
            f"; top: {new[0]['status']} {new[0]['template'][:90]!r} x{new[0]['incident_count']}"
            if new
            else ""
        )
        summary = (
            f"{a.service}: {len(drain.clusters)} templates, {len(new)} new/surging, "
            f"{sum(1 for r in changed if r['status'] == 'DROPPED')} dropped vs baseline{lead}"
        )
        return result, summary, iso(s), iso(e)

    def _get_metric(self, a: GetMetricArgs) -> tuple[dict[str, Any], str, str, str]:
        s, e = self._window(a.start, a.end)
        times, vals = self.store.metric_slice(a.service, a.metric, s, e)
        if not vals:
            raise ValueError("no samples in range")
        step = a.step or max(self.store.metric_step, math.ceil((e - s) / 60 / 10) * 10)
        per = max(1, step // self.store.metric_step)
        points = [
            [iso(times[i]), round(sum(vals[i : i + per]) / len(vals[i : i + per]), 4)]
            for i in range(0, len(vals), per)
        ]
        srt = sorted(vals)
        stats = {
            "min": srt[0],
            "max": srt[-1],
            "mean": round(sum(vals) / len(vals), 4),
            "p50": srt[len(srt) // 2],
            "p95": srt[min(len(srt) - 1, int(len(srt) * 0.95))],
            "last": vals[-1],
        }
        summary = (
            f"{a.service}.{a.metric} {short(s)}-{short(e)}: mean {stats['mean']:.4g}, "
            f"max {stats['max']:.4g}, last {stats['last']:.4g}"
        )
        return (
            {
                "service": a.service,
                "metric": a.metric,
                "step_seconds": per * self.store.metric_step,
                "points": points,
                "stats": stats,
            },
            summary,
            iso(s),
            iso(e),
        )

    def _find_anomalies(self, a: FindAnomaliesArgs) -> tuple[dict[str, Any], str, str, str]:
        s, e = self._window(a.start, a.end)
        times, vals = self.store.metric_slice(a.service, a.metric, s, e)
        if len(vals) < 30:
            raise ValueError("need at least 5 minutes of data")
        nb = max(30, len(vals) // 4)
        if len(vals) >= 360 + 30 + 30:
            # long series: rolling baseline (trailing hour) so diurnal drift does not fire
            onsets = rolling_onsets(vals)
            offset = 0
        else:
            onsets = zscore_onsets(vals[nb:], vals[:nb])
            offset = nb
        on: list[dict[str, Any]] = [
            {"ts": iso(times[offset + o.index]), "direction": o.direction, "z": o.z, "peak": o.peak}
            for o in onsets[:5]
        ]
        shift = level_shift(vals)
        trend = trend_change(vals)
        per_hour = 3600 / self.store.metric_step
        bm, bsd = mean_std(vals[:nb])
        result = {
            "service": a.service,
            "metric": a.metric,
            "baseline": {
                "window": [iso(times[0]), iso(times[nb - 1])],
                "mean": round(bm, 4),
                "std": round(bsd, 4),
            },
            "onsets": on,
            "level_shift": None
            if not shift
            else {
                "ts": iso(times[shift[0]]),
                "before_mean": round(shift[1], 4),
                "after_mean": round(shift[2], 4),
            },
            "trend_change": None
            if not trend
            else {
                "ts": iso(times[trend[0]]),
                "slope_before_per_hour": round(trend[1] * per_hour, 4),
                "slope_after_per_hour": round(trend[2] * per_hour, 4),
            },
        }
        parts = []
        if on:
            parts.append(
                f"first onset {short(parse_ts(on[0]['ts']))} ({on[0]['direction']}, z={on[0]['z']})"
            )
        if result["level_shift"]:
            parts.append(f"level shift at {short(times[shift[0]])}" if shift else "")
        if result["trend_change"]:
            parts.append(f"trend change at {short(times[trend[0]])}" if trend else "")
        summary = f"{a.service}.{a.metric}: " + (
            "; ".join(parts) if parts else "no anomaly detected"
        )
        return result, summary, iso(s), iso(e)

    def _compare_windows(self, a: CompareWindowsArgs) -> tuple[dict[str, Any], str, str, str]:
        s, e = self._window(a.incident_start, a.incident_end)
        bs, be = self._window(a.baseline_start, a.baseline_end)
        if a.metric:
            _, iv = self.store.metric_slice(a.service, a.metric, s, e)
            _, bv = self.store.metric_slice(a.service, a.metric, bs, be)
            if not iv or not bv:
                raise ValueError("no samples in one of the windows")
            im, bm = sum(iv) / len(iv), sum(bv) / len(bv)
            delta = (im - bm) / abs(bm) * 100 if bm else float("inf")
            res = {
                "service": a.service,
                "metric": a.metric,
                "incident": {"mean": round(im, 4), "max": max(iv)},
                "baseline": {"mean": round(bm, 4), "max": max(bv)},
                "delta_pct": round(delta, 1),
            }
            summary = (
                f"{a.service}.{a.metric}: incident mean {im:.4g} vs baseline {bm:.4g} "
                f"({delta:+.0f}%)"
            )
        else:
            self._service(a.service, logs=True)
            assert a.log_template is not None
            rx = _template_regex(a.log_template)
            ic = sum(1 for ln in self.store.log_slice(a.service, s, e) if rx.search(mask(ln.msg)))
            bc = sum(1 for ln in self.store.log_slice(a.service, bs, be) if rx.search(mask(ln.msg)))
            ih, bh = (e - s) / 3600, (be - bs) / 3600
            res = {
                "service": a.service,
                "log_template": a.log_template,
                "incident": {"count": ic, "per_hour": round(ic / ih, 1)},
                "baseline": {"count": bc, "per_hour": round(bc / bh, 1)},
            }
            summary = (
                f"{a.service} template {a.log_template[:60]!r}: {ic} in incident "
                f"({ic / ih:.0f}/h) vs {bc} in baseline ({bc / bh:.0f}/h)"
            )
        return res, summary, iso(s), iso(e)

    def _get_changes(self, a: GetChangesArgs) -> tuple[dict[str, Any], str, str, str]:
        self._service(a.service)
        s, e = self._window(a.start, a.end)
        rows = [
            {k: v for k, v in c.items() if k != "epoch"}
            for c in self.store.changes
            if s <= c["epoch"] <= e and (a.service is None or c["service"] == a.service)
        ]
        summary = f"{len(rows)} changes {short(s)}-{short(e)}" + (
            ": "
            + ", ".join(f"{c['id']} {c['type']} {c['service']} @{c['ts'][11:19]}" for c in rows)
            if rows
            else ""
        )
        return {"changes": rows}, summary, iso(s), iso(e)

    def _service_graph(self, a: ServiceGraphArgs) -> tuple[dict[str, Any], str, None, None]:
        self._service(a.service)
        svc = self.catalog.services[a.service]
        res = {
            "service": a.service,
            "kind": svc.kind,
            "tier": svc.tier,
            "owner": svc.owner,
            "depends_on": svc.depends_on,
            "upstream_callers": self.catalog.upstream(a.service),
            "downstream_dependencies": self.catalog.downstream(a.service),
            "slo": svc.slo,
        }
        summary = (
            f"{a.service} ({svc.kind}) depends on {svc.depends_on or 'nothing'}; "
            f"called by {res['upstream_callers'] or 'nobody'}"
        )
        return res, summary, None, None

    def _search_runbooks(self, a: SearchRunbooksArgs) -> tuple[dict[str, Any], str, None, None]:
        if self._bm25 is None:
            docs = load_runbooks(catalog_dir() / "runbooks")
            for extra in self.catalog.runbook_dirs:
                docs += load_runbooks(Path(extra))
            self._bm25 = BM25(docs)
        hits = self._bm25.search(a.query, a.k)
        res = {
            "results": [
                {"id": d.id, "title": d.title, "score": score, "text": d.text[:1200]}
                for d, score in hits
            ]
        }
        summary = f"runbooks for {a.query!r}: " + (", ".join(d.id for d, _ in hits) or "none")
        return res, summary, None, None


def _template_regex(template: str) -> re.Pattern[str]:
    parts = []
    for tok in template.split():
        if tok == WILDCARD:
            parts.append(r"\S+")
        else:
            parts.append(re.escape(tok))
    return re.compile(r"\s+".join(parts))
