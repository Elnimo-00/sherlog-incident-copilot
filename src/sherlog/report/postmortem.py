"""Blameless postmortem + Slack update. Structure and timeline are deterministic; only the
narrative paragraphs come from the model (or a template, offline)."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from sherlog.timeutil import parse_ts
from sherlog.workflow.state import IncidentState

REQUIRED_SECTIONS = (
    "## Summary",
    "## Impact",
    "## Timeline",
    "## Root cause",
    "## Contributing factors",
    "## What went well",
    "## What went poorly",
    "## Action items",
)


class Narrative(BaseModel):
    model_config = ConfigDict(extra="forbid")

    summary: str
    impact: str
    went_well: list[str] = Field(min_length=1)
    went_poorly: list[str] = Field(min_length=1)
    action_items: list[str] = Field(min_length=1)


def timeline(state: IncidentState) -> list[tuple[str, str]]:
    """(timestamp, event) built only from data timestamps, sorted."""
    rows: list[tuple[str, str]] = []
    if state.alert is None:
        return rows
    d = state.diagnosis
    culprit = d.culprit_change_id if d else None
    fired = parse_ts(state.alert.fired_at)
    for c in state.context.get("changes", []):
        mins = (fired - parse_ts(c["ts"])) / 60
        if c["id"] == culprit or 0 <= mins <= 45:
            tag = " **(root cause)**" if c["id"] == culprit else ""
            rows.append((c["ts"], f"{c['type']} {c['id']} on {c['service']}: {c['summary']}{tag}"))
    hyp = d.hypothesis_id if d else None
    seen: set[str] = set()
    for e in state.evidence:
        if not e.observed_at or e.tool == "verify":
            continue
        key = e.excerpt.split(":")[0]
        relevant = any(a.hypothesis_id == hyp and a.verdict == "supports" for a in e.assessments)
        if relevant and key not in seen:
            seen.add(key)
            rows.append((e.observed_at, f"{e.excerpt} [{e.id}]"))
    rows.append((state.alert.fired_at, f"alert {state.alert.name} fired on {state.alert.service}"))
    rows.append((state.alert.data_until, "sherlog investigation started"))
    if state.approval:
        rows.append(
            (state.approval.at, f"remediation {state.approval.decision} by {state.approval.by}")
        )
    for a in state.actions:
        rows.append((a.at, a.message))
    if state.verification:
        rows.append(
            (
                state.verification.at,
                "verified recovery against SLOs"
                if state.verification.recovered
                else "verification failed: SLOs not restored",
            )
        )
    rows.sort(key=lambda r: parse_ts(r[0]))
    return rows


def deterministic_narrative(state: IncidentState, resolved: bool) -> Narrative:
    a, d = state.alert, state.diagnosis
    what = d.root_cause if d else "root cause not established"
    impact = state.severity_reason or "unknown"
    rejected = [h for h in state.hypotheses if h.status == "rejected"]
    return Narrative(
        summary=(
            f"{a.name if a else 'Alert'} on {a.service if a else '?'} ({state.severity}). "
            f"{what}."
            + ("" if resolved else " The incident was escalated to a human and is UNRESOLVED.")
        ),
        impact=impact,
        went_well=[
            f"{len(state.hypotheses)} hypotheses were tested against {len(state.evidence)} evidence items",
            f"{len(rejected)} plausible-looking alternatives were ruled out with evidence",
        ]
        + (["the fix was verified against SLOs"] if resolved else []),
        went_poorly=(["the first fix did not work"] if state.failed_fixes else [])
        + (
            ["the alert fired on a symptom, not the cause"]
            if d and a and d.service != a.service
            else []
        )
        + ["detection relied on a threshold alert rather than the change itself"],
        action_items=[
            "add a pre-deploy / pre-change check that would have caught this",
            "add alerting on the leading signal identified in this investigation",
        ],
    )


def render(state: IncidentState, narrative: Narrative, resolved: bool) -> str:
    a, d = state.alert, state.diagnosis
    title = f"{a.name} on {a.service}" if a else "Incident"
    status = "Resolved" if resolved else "UNRESOLVED (escalated)"
    lines = [
        f"# Postmortem: {title}",
        "",
        f"**Status:** {status} · **Severity:** {state.severity or 'n/a'} · **Run:** `{state.run_id}`",
        "",
        "_Blameless: this document describes systems and decisions, not people._",
        "",
        "## Summary",
        "",
        narrative.summary,
        "",
        "## Impact",
        "",
        narrative.impact,
        "",
        "## Timeline",
        "",
        "| time (UTC) | event |",
        "|---|---|",
    ]
    for t, text in timeline(state):
        lines.append(f"| {t[11:19]} | {text.replace('|', '/')} |")
    lines += ["", "## Root cause", ""]
    if d:
        lines.append(
            f"{d.root_cause} (category `{d.category}`, service `{d.service}`, "
            f"change `{d.culprit_change_id or 'none'}`, confidence {d.confidence:.2f}). "
            f"Evidence: {', '.join(d.cited_evidence)}."
        )
    else:
        lines.append("Not established. See the escalation hand-off.")
    lines += ["", "## Contributing factors", ""]
    factors = list(d.contributing_factors) if d else []
    factors += [f"Security: {n}" for n in state.security_notes if not any(n in f for f in factors)]
    lines += [f"- {f}" for f in factors] or ["- none identified"]
    lines += ["", "### Hypotheses ruled out", ""]
    for h in state.hypotheses:
        if h.status == "rejected":
            lines.append(f"- {h.id} {h.statement} — {h.rejection_reason}")
    if not any(h.status == "rejected" for h in state.hypotheses):
        lines.append("- none")
    lines += ["", "## What went well", ""] + [f"- {x}" for x in narrative.went_well]
    lines += ["", "## What went poorly", ""] + [f"- {x}" for x in narrative.went_poorly]
    lines += ["", "## Action items", "", "| item | owner |", "|---|---|"]
    lines += [f"| {x} | TODO |" for x in narrative.action_items]
    return "\n".join(lines) + "\n"


def slack_update(state: IncidentState, resolved: bool) -> str:
    a, d = state.alert, state.diagnosis
    icon = ":white_check_mark:" if resolved else ":rotating_light:"
    head = f"{icon} *{state.severity}* {a.name if a else ''} on `{a.service if a else ''}`"
    body = [f"*Cause:* {d.root_cause}" if d else "*Cause:* under investigation (escalated)"]
    if state.actions:
        body.append("*Actions:* " + "; ".join(x.message for x in state.actions))
    body.append(
        "*Status:* "
        + (
            "recovered and verified against SLOs"
            if resolved
            else "escalated to on-call; see hand-off"
        )
    )
    return "\n".join([head, *body])


def context_for_model(state: IncidentState, resolved: bool) -> dict[str, Any]:
    return {
        "resolved": resolved,
        "alert": state.alert.model_dump() if state.alert else None,
        "severity": state.severity,
        "severity_reason": state.severity_reason,
        "diagnosis": state.diagnosis.model_dump() if state.diagnosis else None,
        "timeline": timeline(state),
        "actions": [a.model_dump() for a in state.actions],
        "verification": state.verification.model_dump() if state.verification else None,
        "rejected_hypotheses": [
            {"id": h.id, "statement": h.statement, "reason": h.rejection_reason}
            for h in state.hypotheses
            if h.status == "rejected"
        ],
        "failed_fixes": state.failed_fixes,
        "security_notes": state.security_notes,
    }
