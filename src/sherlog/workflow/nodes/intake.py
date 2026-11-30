"""intake, triage, gather_context: deterministic, no model calls.

Not every step of an agent needs an LLM. Validating input, scoring severity from metrics,
walking a dependency graph and pulling the change log are cheaper, faster and more
predictable as code. The model is only brought in where judgement is needed.
"""

from __future__ import annotations

from typing import Any

from sherlog.timeutil import iso
from sherlog.workflow.context import RunContext
from sherlog.workflow.nodes.common import event, mean_between, sync_evidence, ts
from sherlog.workflow.state import Alert, IncidentState

INCIDENT_LOOKBACK = 30 * 60
BASELINE_GAP = 3600


def intake(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    raw = state.raw_alert or ctx.store.alert
    alert = Alert.model_validate(raw)  # invalid alert -> raises -> escalate
    if alert.status != "firing":
        raise ValueError(f"alert {alert.id} is {alert.status!r}, not firing")
    _ = ctx.store.logs  # load + redact everything before any model sees it
    redactions = dict(ctx.store.redactor.counts)
    dup = ctx.open_incidents.get(alert.fingerprint)
    if dup and dup != state.run_id:
        return {
            "alert": alert,
            "redactions": redactions,
            "duplicate_of": dup,
            "status": "duplicate",
            "events": event(
                state,
                "intake",
                "duplicate",
                f"{alert.name} on {alert.service} is already open as {dup}; attached",
                alert.fired_at,
            ),
        }
    n = sum(redactions.values())
    return {
        "alert": alert,
        "redactions": redactions,
        "events": event(
            state,
            "intake",
            "alert",
            f"{alert.name} fired on {alert.service}: {alert.metric} "
            f"{alert.value:.4g} {alert.op} {alert.threshold:g}; redacted {n} secrets/PII",
            alert.fired_at,
        ),
    }


def severity(ctx: RunContext, alert: Alert) -> tuple[str, str]:
    s, e = ts(alert.fired_at) - 300, ts(alert.data_until)
    gw = max(
        [mean_between(ctx, svc, "error_rate", s, e) or 0.0 for svc in ctx.catalog.edge()] or [0.0]
    )
    rev = max(
        [mean_between(ctx, svc, "error_rate", s, e) or 0.0 for svc in ctx.catalog.critical()]
        or [0.0]
    )
    breaches = []
    slo_metric = {
        "error_rate": ("error_rate", ">"),
        "latency_p99_ms": ("latency_p99_ms", ">"),
        "queue_depth_max": ("queue_depth", ">"),
        "cpu_pct_max": ("cpu_pct", ">"),
        "disk_used_pct_max": ("disk_used_pct", ">"),
        "cache_hit_rate_min": ("cache_hit_rate", "<"),
    }
    for name, svc in ctx.catalog.services.items():
        for key, limit in svc.slo.items():
            if key not in slo_metric:
                continue  # synthetic probes are not user impact
            metric, op = slo_metric[key]
            v = mean_between(ctx, name, metric, s, e)
            if v is not None and (v > limit if op == ">" else v < limit):
                breaches.append(f"{name}.{metric}={v:.3g}")
    crit = "/".join(ctx.catalog.critical()) or "critical-path"
    facts = f"edge 5xx {gw:.1%}, {crit} errors {rev:.1%}"
    if gw >= 0.10 or rev >= 0.5:
        return "SEV1", f"major user impact: {facts}"
    if gw >= 0.02 or rev >= 0.10:
        return "SEV2", f"significant user impact: {facts}"
    if breaches:
        return "SEV3", f"SLO breach without broad user errors ({', '.join(breaches[:4])}); {facts}"
    return "SEV4", f"no user-facing SLO breach; {facts}"


def triage(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    assert state.alert is not None
    sev, why = severity(ctx, state.alert)
    svc = state.alert.service
    radius = {"upstream": ctx.catalog.upstream(svc), "downstream": ctx.catalog.downstream(svc)}
    return {
        "severity": sev,
        "severity_reason": why,
        "blast_radius": radius,
        "events": event(
            state,
            "triage",
            "severity",
            f"{sev}: {why}; blast radius up={radius['upstream']} down={radius['downstream']}",
        ),
    }


def gather_context(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    assert state.alert is not None
    a = state.alert
    fired, until = ts(a.fired_at), ts(a.data_until)
    inc_s = fired - INCIDENT_LOOKBACK
    start = ctx.store.window_start
    inc_s = max(inc_s, start + 60)
    # baseline: an equal-length window ending an hour before the incident window, or as much
    # healthy history as the snapshot has when it is shorter than that
    base_e = max(start + 30, inc_s - min(BASELINE_GAP, (inc_s - start) / 2))
    base_s = max(start, base_e - (until - inc_s))
    w = {
        "incident": [iso(inc_s), iso(until)],
        "baseline": [iso(base_s), iso(base_e)],
        "data": [iso(ctx.store.window_start), iso(until)],
    }
    reg = ctx.registry
    changes = reg.call("get_changes", {})["changes"]
    for c in changes:
        c["minutes_before_alert"] = round((fired - ts(c["ts"])) / 60, 1)
    graph = (
        reg.call("get_service_graph", {"service": a.service})
        if a.service in ctx.catalog.services
        else {}
    )
    runbooks = reg.call(
        "search_runbooks", {"query": f"{a.name} {a.summary} {a.service} {a.metric}"}
    )
    svcs = [
        a.service,
        *ctx.catalog.edge(),
        *ctx.catalog.services.get(a.service, _none()).depends_on,
    ]
    checks: list[tuple[str, str]] = []
    for svc in dict.fromkeys(svcs):
        for metric in ("error_rate", "latency_p99_ms"):
            if svc in ctx.store.series and metric in ctx.store.series[svc]:
                checks.append((svc, metric))
    checks.append((a.service, a.metric))
    for name, spec in ctx.catalog.services.items():  # saturation of shared stateful deps
        if spec.kind == "stateful":
            checks += [(name, "cpu_pct"), (name, "cache_hit_rate")]
    anomalies = []
    for svc, metric in dict.fromkeys(checks):
        if svc not in ctx.store.series or metric not in ctx.store.series[svc]:
            continue
        r = reg.call("find_anomalies", {"service": svc, "metric": metric})
        if r["onsets"] or r["level_shift"]:
            anomalies.append(
                {
                    "service": svc,
                    "metric": metric,
                    "evidence_id": r["evidence_id"],
                    "first_onset": r["onsets"][0] if r["onsets"] else None,
                    "level_shift": r["level_shift"],
                    "trend_change": r["trend_change"],
                }
            )
    comparison = reg.call(
        "compare_windows",
        {
            "service": a.service,
            "metric": a.metric,
            "incident_start": w["incident"][0],
            "incident_end": w["incident"][1],
            "baseline_start": w["baseline"][0],
            "baseline_end": w["baseline"][1],
        },
    )
    onsets = sorted(x["first_onset"]["ts"] for x in anomalies if x["first_onset"])
    context = {
        "windows": w,
        "changes": changes,
        "service_graph": graph,
        "blast_radius": state.blast_radius,
        "anomalies": anomalies,
        "earliest_onset": onsets[0] if onsets else None,
        "alert_metric_vs_baseline": comparison["summary"],
        "runbooks": [{"id": r["id"], "title": r["title"]} for r in runbooks["results"]],
        "deploy_versions": {
            svc: _versions(ctx, svc)
            for svc in ctx.catalog.services
            if _versions(ctx, svc)["current"]
        },
        "flags": {k: v.get("default") for k, v in ctx.catalog.flags.items()},
    }
    return {
        "context": context,
        "evidence": sync_evidence(state, ctx, 0),
        "events": event(
            state,
            "gather_context",
            "context",
            f"{len(changes)} changes, {len(anomalies)} anomalous series, earliest onset "
            f"{(onsets[0][11:19]) if onsets else 'n/a'}; runbooks: "
            f"{', '.join(r['id'] for r in runbooks['results'])}",
        ),
    }


def _versions(ctx: RunContext, svc: str) -> dict[str, Any]:
    previous, current = ctx.policy.deploy_versions(svc)
    return {"current": current, "previous": sorted(previous)}


class _none:
    depends_on: list[str] = []
