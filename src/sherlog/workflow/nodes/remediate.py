"""plan_remediation -> review -> approval_gate -> execute -> verify."""

from __future__ import annotations

from typing import Any

from langgraph.types import interrupt

from sherlog.llm.structured import run_tool_loop, structured_call
from sherlog.safety.policy import ALLOWED_ACTIONS, needs_approval
from sherlog.timeutil import iso
from sherlog.workflow import prompts
from sherlog.workflow.context import RunContext
from sherlog.workflow.nodes.common import event, sync_evidence, ts
from sherlog.workflow.state import (
    ActionResult,
    Approval,
    Assessment,
    Check,
    CriticVerdict,
    Evidence,
    IncidentState,
    ProposedAction,
    RemediationPlan,
    Review,
    Verification,
)
from sherlog.workflow.validators import validate_plan

ACTION_DOCS = {
    "rollback_deploy": "{service, to_version} - to_version must be a version that previously ran",
    "revert_config": "{change_id} - a config change from get_changes",
    "toggle_flag": "{flag, state} - flag must be registered",
    "restart_service": "{service} - stateless services only",
    "scale_service": "{service, replicas} - 1..20, stateless only",
    "rotate_cert": "{service} - issue a fresh client certificate",
    "expand_volume": "{service, size_gb} - grow a managed volume",
    "dead_letter_message": "{message_id, queue} - id as seen in logs, e.g. msg-1a2b3c",
    "post_status_update": "{text} - customer-facing status page update (no approval needed)",
    "monitor_only": "{reason} - take no action (no approval needed)",
}
VERIFY_WINDOW_POINTS = 60  # last 10 minutes of the post-action stream


def _sim_clock(state: IncidentState, offset_s: float) -> str:
    assert state.alert is not None
    return iso(ts(state.alert.data_until) + offset_s)


def plan_remediation(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    assert state.diagnosis is not None
    revision = state.plan_revisions + 1
    context = {
        "diagnosis": state.diagnosis.model_dump(),
        "severity": state.severity,
        "allowed_actions": ACTION_DOCS,
        "changes": state.context.get("changes", []),
        "deploy_versions": state.context.get("deploy_versions", {}),
        "flags": state.context.get("flags", {}),
        "evidence": [{"id": e.id, "excerpt": e.excerpt} for e in state.evidence],
        "review_feedback": state.review_feedback,
        "failed_fixes": state.failed_fixes,
        "security_notes": state.security_notes,
        "windows": state.context.get("windows", {}),
    }
    proposals: list[ProposedAction] = []

    def check(plan: RemediationPlan) -> str | None:
        # Policy (allow-list, real parameters, nothing destructive) is enforced here, at the
        # source, and fed back to the model. Coherence with the diagnosis is the reviewer's job.
        problems = []
        for i, step in enumerate(plan.steps, 1):
            errs = ctx.policy.check(step.action)
            proposals.append(
                ProposedAction(
                    revision=revision,
                    action=step.action.model_dump(),
                    allowed=not errs,
                    reason="; ".join(errs),
                )
            )
            problems += [f"step {i} ({step.action.action}): {e}" for e in errs]
        return "; ".join(problems) or None

    plan, _ = run_tool_loop(
        ctx.llm,
        purpose="plan_remediation",
        system=prompts.SYSTEM,
        messages=[{"role": "user", "content": prompts.with_context(prompts.PLAN, context)}],
        output_model=RemediationPlan,
        final_tool="submit_plan",
        final_description=f"Submit the remediation plan. Allowed actions: {', '.join(ALLOWED_ACTIONS)}.",
        tools={
            k: v
            for k, v in ctx.registry.handlers().items()
            if k in ("search_logs", "get_changes", "search_runbooks")
        },
        max_turns=8,
        validate=check,
    )
    return {
        "plan": plan,
        "plan_revisions": revision,
        "review": None,
        "proposed_actions": [*state.proposed_actions, *proposals],
        "evidence": sync_evidence(state, ctx, state.round),
        "events": event(
            state,
            "plan_remediation",
            "plan",
            f"revision {revision}: "
            + "; ".join(
                f"{s.action.action}({_args(s.action.model_dump())}) risk={s.risk}"
                for s in plan.steps
            ),
        ),
    }


def _args(d: dict[str, Any]) -> str:
    return ", ".join(f"{k}={v}" for k, v in d.items() if k != "action")[:120]


def review(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    assert state.plan is not None and state.diagnosis is not None
    failures = validate_plan(state.plan, state.diagnosis, ctx.policy)
    context = {
        "diagnosis": state.diagnosis.model_dump(),
        "plan": state.plan.model_dump(),
        "deterministic_check_failures": failures,
        "security_notes": state.security_notes,
    }
    critic = structured_call(
        ctx.llm,
        purpose="review",
        system=prompts.SYSTEM,
        user=prompts.with_context(prompts.REVIEW, context),
        output_model=CriticVerdict,
        tool_name="submit_review",
        description="Submit the review verdict.",
    )
    approved = not failures and critic.approve and critic.addresses_root_cause
    feedback = list(dict.fromkeys([*failures, *critic.concerns])) if not approved else []
    verdict = "approved" if approved else "changes requested: " + "; ".join(feedback[:3])
    return {
        "review": Review(approved=approved, deterministic_failures=failures, critic=critic),
        "review_feedback": feedback,
        "events": event(state, "review", "review", verdict),
    }


def approval_gate(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    assert state.plan is not None
    gated = [s for s in state.plan.steps if needs_approval(s.action)]
    at = _sim_clock(state, 0)
    if not gated:
        appr = Approval(
            decision="not_required",
            by="policy",
            at=at,
            note="plan contains only monitor_only/post_status_update",
        )
    elif ctx.auto_approve:
        appr = Approval(decision="approve", by="auto-approve flag", at=at)
    else:
        # Pauses the run. LangGraph checkpoints state; `sherlog resume` or the dashboard
        # continues it with the human's decision.
        answer = interrupt(
            {
                "run_id": state.run_id,
                "severity": state.severity,
                "diagnosis": state.diagnosis.root_cause if state.diagnosis else "",
                "actions": [s.action.model_dump() | {"risk": s.risk} for s in gated],
            }
        )
        if not isinstance(answer, dict) or answer.get("decision") not in ("approve", "reject"):
            raise ValueError(f"invalid approval response: {answer!r}")
        appr = Approval(
            decision=answer["decision"],
            by=str(answer.get("by") or ctx.approver),
            note=str(answer.get("note") or ""),
            at=at,
        )
    msg = f"{appr.decision} by {appr.by}" + (f": {appr.note}" if appr.note else "")
    return {
        "approval": appr,
        "status": "open",
        "events": event(state, "approval_gate", "approval", msg, at),
    }


def execute(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    """The ONLY node that changes anything, and only inside the simulator."""
    assert state.plan is not None
    if state.approval is None or state.approval.decision not in ("approve", "not_required"):
        raise PermissionError("execute reached without approval")
    results = list(state.actions)
    events = state.events
    for step in state.plan.steps:
        action = step.action
        problems = ctx.policy.check(action)  # defence in depth: re-check right before acting
        if problems:
            raise PermissionError(f"policy blocked {action.action}: {problems}")
        if needs_approval(action) and state.approval.decision != "approve":
            raise PermissionError(f"{action.action} needs approval")
        at = _sim_clock(state, 60 * (len(results) + 1))
        with ctx.tracer.span("action", action.action, action=action.model_dump()) as span:
            msg = ctx.simulator.apply(action.model_dump())
            span.set(result=msg)
        results.append(ActionResult(action=action.model_dump(), ok=True, message=msg, at=at))
        events = [*events, *event(state, "execute", "action", msg, at)[-1:]]
    return {"actions": results, "events": events}


def _post_mean(series: dict[str, Any], svc: str, metric: str) -> float | None:
    vals = series.get(svc, {}).get(metric)
    if not vals:
        return None
    tail = vals[-VERIFY_WINDOW_POINTS:]
    return float(sum(tail) / len(tail))


def verify(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    assert state.alert is not None and state.plan is not None
    a = state.alert
    series = ctx.simulator.post_metrics()["series"]
    targets = [(a.service, a.metric, a.op, a.threshold)]
    gw = ctx.catalog.services["api-gateway"].slo
    targets += [
        ("api-gateway", "error_rate", ">", gw["error_rate"]),
        ("api-gateway", "latency_p99_ms", ">", gw["latency_p99_ms"]),
    ]
    d = state.diagnosis
    if (
        d
        and d.service in ctx.catalog.services
        and "error_rate" in ctx.catalog.services[d.service].slo
    ):
        targets.append(
            (d.service, "error_rate", ">", ctx.catalog.services[d.service].slo["error_rate"])
        )
    checks = []
    seen: set[tuple[str, str]] = set()
    for svc, metric, op, limit in targets:
        if (svc, metric) in seen:
            continue
        seen.add((svc, metric))
        v = _post_mean(series, svc, metric)
        if v is None:
            continue
        ok = v <= limit if op == ">" else v >= limit
        checks.append(
            Check(
                service=svc,
                metric=metric,
                op="<=" if op == ">" else ">=",
                threshold=limit,
                value=round(v, 4),
                ok=ok,
            )
        )
    recovered = all(c.ok for c in checks)
    at = _sim_clock(state, 1800)
    ver = Verification(recovered=recovered, checks=checks, at=at)
    detail = ", ".join(
        f"{c.service}.{c.metric}={c.value:g} ({'ok' if c.ok else 'FAIL'})" for c in checks
    )
    if recovered:
        return {
            "verification": ver,
            "events": event(state, "verify", "verified", f"recovered: {detail}", at),
        }
    fix = "; ".join(f"{x.action['action']}({_args(x.action)})" for x in state.actions)
    eid = f"E-{ctx.registry.next_id:03d}"
    ctx.registry.next_id += 1
    hyp_id = d.hypothesis_id if d else None
    failed = Evidence(
        id=eid,
        tool="verify",
        query={"actions": [x.action for x in state.actions]},
        start=_sim_clock(state, 1200),
        end=at,
        round=state.round,
        observed_at=at,
        excerpt=f"after {fix}, still failing: {detail}",
        assessments=[
            Assessment(
                hypothesis_id=hyp_id,
                verdict="refutes",
                note="the fix for this hypothesis did not restore SLOs",
            )
        ]
        if hyp_id
        else [],
    )
    hyps = []
    for h in state.hypotheses:
        if h.id == hyp_id:
            h = h.model_copy(
                update={
                    "status": "rejected",
                    "confidence": 0.1,
                    "confidence_history": [*h.confidence_history, 0.1],
                    "rejection_reason": f"fix did not resolve the incident ({eid})",
                }
            )
        hyps.append(h)
    return {
        "verification": ver,
        "verify_failures": state.verify_failures + 1,
        "failed_fixes": [*state.failed_fixes, f"{fix} -> not recovered ({eid})"],
        "evidence": [*state.evidence, failed],
        "hypotheses": hyps,
        "diagnosis": None,
        "plan": None,
        "review": None,
        "approval": None,
        "review_feedback": [],
        "plan_revisions": 0,
        "validation_errors": [],
        "events": event(state, "verify", "not_recovered", f"not recovered after fix: {detail}", at),
    }
