"""Helpers shared by nodes."""

from __future__ import annotations

from typing import Any

from sherlog.timeutil import iso, parse_ts
from sherlog.tools.registry import ToolEvidence
from sherlog.workflow.context import RunContext
from sherlog.workflow.state import Event, Evidence, IncidentState


def event(
    state: IncidentState, node: str, kind: str, message: str, at: float | str | None = None
) -> list[Event]:
    when = (
        at
        if isinstance(at, str)
        else iso(at)
        if at is not None
        else (state.alert.data_until if state.alert else iso(0))
    )
    return [*state.events, Event(at=when, node=node, kind=kind, message=message)]


def windows(state: IncidentState) -> dict[str, list[str]]:
    w: dict[str, list[str]] = state.context.get("windows", {})
    return w


def observed_at(ev: ToolEvidence, result: dict[str, Any] | None) -> str | None:
    if not result:
        return None
    if ev.tool == "search_logs":
        return result.get("first_seen")
    if ev.tool == "top_log_patterns":
        for row in result.get("changed", []):
            if row.get("status") in ("NEW", "SURGING") and row.get("first_seen"):
                return str(row["first_seen"])
    if ev.tool == "find_anomalies":
        if result.get("onsets"):
            return str(result["onsets"][0]["ts"])
        if result.get("trend_change"):
            return str(result["trend_change"]["ts"])
    return None


def sync_evidence(state: IncidentState, ctx: RunContext, round_: int) -> list[Evidence]:
    """Turn tool evidence minted since the last sync into state Evidence items."""
    have = {e.id for e in state.evidence}
    out = list(state.evidence)
    results = {ev.id: res for ev, res in ctx.registry.cache.values()}
    for ev in ctx.registry.evidence:
        if ev.id in have:
            continue
        obs = observed_at(ev, results.get(ev.id))
        out.append(
            Evidence(
                id=ev.id,
                tool=ev.tool,
                query=ev.args,
                start=ev.start,
                end=ev.end,
                excerpt=ev.summary + (f" (observed {obs[11:19]})" if obs else ""),
                round=round_,
                observed_at=obs,
            )
        )
    return out


def mean_between(
    ctx: RunContext, service: str, metric: str, start: float, end: float
) -> float | None:
    try:
        _, vals = ctx.store.metric_slice(service, metric, start, end)
    except KeyError:
        return None
    return sum(vals) / len(vals) if vals else None


def ts(value: str) -> float:
    return parse_ts(value)
