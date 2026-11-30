"""postmortem, escalate, close."""

from __future__ import annotations

from typing import Any

from sherlog.llm.structured import structured_call
from sherlog.report.postmortem import (
    Narrative,
    context_for_model,
    deterministic_narrative,
    render,
    slack_update,
)
from sherlog.workflow import prompts
from sherlog.workflow.context import RunContext
from sherlog.workflow.nodes.common import event
from sherlog.workflow.state import IncidentState


def postmortem(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    narrative = structured_call(
        ctx.llm,
        purpose="postmortem",
        system=prompts.SYSTEM,
        user=prompts.with_context(prompts.POSTMORTEM, context_for_model(state, True)),
        output_model=Narrative,
        tool_name="submit_postmortem",
        description="Submit the postmortem narrative sections.",
    )
    return {
        "postmortem_md": render(state, narrative, True),
        "slack_update": slack_update(state, True),
        "status": "resolved",
        "events": event(
            state,
            "postmortem",
            "postmortem",
            "blameless postmortem drafted",
            state.verification.at if state.verification else None,
        ),
    }


def _reason(state: IncidentState) -> str:
    if state.error:
        return f"internal error, failing safe to a human: {state.error}"
    if state.approval and state.approval.decision == "reject":
        return f"on-call rejected the proposed fix: {state.approval.note or 'no note'}"
    if state.verify_failures:
        return "fixes were applied but did not restore SLOs"
    if state.validation_errors:
        return "diagnosis could not be grounded in evidence: " + "; ".join(
            state.validation_errors[:3]
        )
    if state.review and not state.review.approved:
        return "no remediation plan passed review: " + "; ".join(state.review_feedback[:3])
    return "investigation could not reach a confident, verified fix"


def escalate(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    """Fail-safe hand-off. Deliberately makes no model calls, so it works even when the
    reason for escalating is that the model or the budget failed."""
    reason = _reason(state)
    package = {
        "reason": reason,
        "severity": state.severity,
        "alert": state.alert.model_dump() if state.alert else state.raw_alert,
        "known": state.diagnosis.root_cause if state.diagnosis else None,
        "hypotheses_tested": [
            {
                "id": h.id,
                "statement": h.statement,
                "status": h.status,
                "confidence": h.confidence,
                "reason": h.rejection_reason,
            }
            for h in state.hypotheses
        ],
        "evidence": [{"id": e.id, "excerpt": e.excerpt} for e in state.evidence][-25:],
        "actions_taken": [a.message for a in state.actions],
        "security_notes": state.security_notes,
        "suggested_next_steps": [
            "review the top supported hypothesis and its evidence IDs",
            "check the changes listed in the timeline with their owners",
            "page the owning team of the diagnosed service"
            if state.diagnosis
            else "page the owning team of the alerting service",
        ],
    }
    pm = render(state, deterministic_narrative(state, False), False)
    return {
        "escalation": package,
        "status": "escalated",
        "postmortem_md": pm,
        "slack_update": slack_update(state, False),
        "events": event(state, "escalate", "escalated", reason),
    }


def close(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    status = "duplicate" if state.duplicate_of else "resolved"
    return {
        "status": status,
        "events": event(
            state,
            "close",
            "closed",
            f"incident {status}",
            state.events[-1].at if state.events else None,
        ),
    }
