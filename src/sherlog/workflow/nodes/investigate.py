"""hypothesize -> test -> diagnose: the investigation loop."""

from __future__ import annotations

from typing import Any

from sherlog.llm.base import ToolSpec
from sherlog.llm.structured import run_tool_loop, structured_call
from sherlog.workflow import prompts
from sherlog.workflow.context import RunContext
from sherlog.workflow.nodes.common import event, sync_evidence, windows
from sherlog.workflow.state import (
    Assessment,
    Diagnosis,
    Hypothesis,
    HypothesisDraft,
    HypothesisSet,
    IncidentState,
    Prediction,
    TestFindings,
)
from sherlog.workflow.validators import validate_diagnosis

REJECT_BELOW = 0.15


def _materialize(drafts: list[HypothesisDraft], start: int, round_: int) -> list[Hypothesis]:
    out = []
    for i, d in enumerate(drafts, start):
        hid = f"H{i}"
        out.append(
            Hypothesis(
                id=hid,
                statement=d.statement,
                category=d.category,
                service=d.service,
                change_id=d.change_id,
                tests=d.tests,
                prior=d.prior,
                confidence=d.prior,
                confidence_history=[d.prior],
                added_round=round_,
                predictions=[
                    Prediction(id=f"{hid}.P{k}", description=p.description, check=p.check)
                    for k, p in enumerate(d.predictions, 1)
                ],
            )
        )
    return out


def _check_drafts(drafts: list[HypothesisDraft], ctx: RunContext) -> str | None:
    change_ids = {c["id"] for c in ctx.store.changes}
    known = set(ctx.catalog.services) | set(ctx.store.services_with_logs())
    for d in drafts:
        if d.service not in known:
            return f"hypothesis service {d.service!r} is not a known service: {sorted(known)}"
        if d.change_id and d.change_id not in change_ids:
            return f"change {d.change_id!r} does not exist; known: {sorted(change_ids)}"
    return None


def _hyp_view(h: Hypothesis) -> dict[str, Any]:
    return h.model_dump(exclude={"confidence_history", "tests"})


def _evidence_view(state: IncidentState) -> list[dict[str, Any]]:
    return [
        {
            "id": e.id,
            "tool": e.tool,
            "excerpt": e.excerpt,
            "observed_at": e.observed_at,
            "assessments": [a.model_dump() for a in e.assessments],
        }
        for e in state.evidence
    ]


def hypothesize(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    assert state.alert is not None
    round_ = state.round + 1
    c = state.context
    context = {
        "alert": state.alert.model_dump(),
        "severity": state.severity,
        "round": round_,
        "windows": c["windows"],
        "changes": c["changes"],
        "anomalies": c["anomalies"],
        "earliest_onset": c["earliest_onset"],
        "blast_radius": c["blast_radius"],
        "service_graph": c["service_graph"],
        "runbooks": c["runbooks"],
        "alert_metric_vs_baseline": c["alert_metric_vs_baseline"],
        "services_with_logs": ctx.store.services_with_logs(),
        "edge": ctx.catalog.edge(),
        "previous_hypotheses": [_hyp_view(h) for h in state.hypotheses],
        "failed_fixes": state.failed_fixes,
        "evidence_so_far": _evidence_view(state),
    }
    out = structured_call(
        ctx.llm,
        purpose="hypothesize",
        system=prompts.SYSTEM,
        user=prompts.with_context(prompts.HYPOTHESIZE, context),
        output_model=HypothesisSet,
        tool_name="submit_hypotheses",
        description="Submit 2-4 ranked root-cause hypotheses.",
        validate=lambda hs: _check_drafts(hs.hypotheses, ctx),
    )
    new = _materialize(out.hypotheses, len(state.hypotheses) + 1, round_)
    return {
        "round": round_,
        "hypotheses": [*state.hypotheses, *new],
        "cycle_test_rounds": 0,
        "events": event(
            state,
            "hypothesize",
            "hypotheses",
            f"round {round_}: "
            + "; ".join(f"{h.id} {h.category} @{h.service} (p={h.prior:.2f})" for h in new),
        ),
    }


def _limited(
    handlers: dict[str, tuple[ToolSpec, Any]], limit: int
) -> dict[str, tuple[ToolSpec, Any]]:
    used = {"n": 0}

    def wrap(fn: Any) -> Any:
        def call(args: dict[str, Any]) -> Any:
            if used["n"] >= limit:
                raise RuntimeError(
                    f"tool budget for this round ({limit}) is spent; call record_findings now"
                )
            used["n"] += 1
            return fn(args)

        return call

    return {k: (spec, wrap(fn)) for k, (spec, fn) in handlers.items()}


def test(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    assert state.alert is not None
    open_h = [h for h in state.hypotheses if h.status != "rejected"]
    allowed_new = max(0, ctx.max_new_hypotheses - state.new_hypotheses_added)
    context = {
        "alert": state.alert.model_dump(),
        "round": state.round,
        "test_round": state.test_rounds + 1,
        "windows": windows(state),
        "changes": state.context.get("changes", []),
        "anomalies": state.context.get("anomalies", []),
        "hypotheses": [_hyp_view(h) for h in open_h],
        "evidence_so_far": _evidence_view(state),
        "validation_errors": state.validation_errors,
        "failed_fixes": state.failed_fixes,
        "max_tool_calls": ctx.max_tool_calls_per_round,
        "services_with_logs": ctx.store.services_with_logs(),
        "edge": ctx.catalog.edge(),
        "new_hypotheses_allowed": allowed_new,
    }
    hyp_ids = {h.id for h in state.hypotheses}
    pred_ids = {p.id: h.id for h in state.hypotheses for p in h.predictions}

    def check(f: TestFindings) -> str | None:
        known_ev = {e.id for e in state.evidence} | {e.id for e in ctx.registry.evidence}
        for a in f.assessments:
            if a.evidence_id not in known_ev:
                return f"evidence {a.evidence_id} does not exist; only cite IDs returned by tools"
            if a.hypothesis_id not in hyp_ids:
                return f"unknown hypothesis {a.hypothesis_id}"
            if a.prediction_id and pred_ids.get(a.prediction_id) != a.hypothesis_id:
                return f"prediction {a.prediction_id} does not belong to {a.hypothesis_id}"
        for u in f.confidence_updates:
            if u.hypothesis_id not in hyp_ids:
                return f"unknown hypothesis {u.hypothesis_id}"
        if len(f.new_hypotheses) > allowed_new:
            return f"at most {allowed_new} new hypotheses are allowed"
        return _check_drafts(f.new_hypotheses, ctx)

    findings, _ = run_tool_loop(
        ctx.llm,
        purpose="test",
        system=prompts.SYSTEM,
        messages=[
            {
                "role": "user",
                "content": prompts.with_context(
                    prompts.TEST.format(new_allowed=allowed_new), context
                ),
            }
        ],
        output_model=TestFindings,
        final_tool="record_findings",
        final_description="Record evidence assessments, confidence updates and any new hypotheses.",
        tools=_limited(ctx.registry.handlers(), ctx.max_tool_calls_per_round),
        max_turns=ctx.max_tool_calls_per_round + 4,
        validate=check,
    )

    evidence = sync_evidence(state, ctx, state.round)
    by_id = {e.id: e for e in evidence}
    for a in findings.assessments:
        e = by_id[a.evidence_id]
        e.assessments = [
            x
            for x in e.assessments
            if x.hypothesis_id != a.hypothesis_id or x.prediction_id != a.prediction_id
        ]
        e.assessments.append(
            Assessment(
                hypothesis_id=a.hypothesis_id,
                prediction_id=a.prediction_id,
                verdict=a.verdict,
                note=a.note,
            )
        )
    updates = {u.hypothesis_id: u for u in findings.confidence_updates}
    hyps = []
    for h in state.hypotheses:
        h = h.model_copy(deep=True)
        u = updates.get(h.id)
        if u is not None:
            h.confidence = u.confidence
            h.confidence_history.append(u.confidence)
            if u.reject or u.confidence < REJECT_BELOW:
                h.status, h.rejection_reason = "rejected", u.reason or "refuted by evidence"
            elif u.confidence >= 0.6:
                h.status = "supported"
            else:
                h.status = "open"
        hyps.append(h)
    added = _materialize(findings.new_hypotheses, len(hyps) + 1, state.round)
    notes = list(dict.fromkeys([*state.security_notes, *findings.security_notes]))
    summary = "; ".join(
        f"{h.id} {h.confidence:.2f}{' REJECTED' if h.status == 'rejected' else ''}" for h in hyps
    )
    if added:
        summary += "; new: " + ", ".join(f"{h.id} {h.category} @{h.service}" for h in added)
    return {
        "hypotheses": [*hyps, *added],
        "evidence": evidence,
        "test_rounds": state.test_rounds + 1,
        "cycle_test_rounds": state.cycle_test_rounds + 1,
        "new_hypotheses_added": state.new_hypotheses_added + len(added),
        "security_notes": notes,
        "validation_errors": [],
        "events": event(
            state,
            "test",
            "findings",
            f"test round {state.test_rounds + 1}: {len(findings.assessments)} assessments; "
            + summary,
        ),
    }


def diagnose(state: IncidentState, ctx: RunContext) -> dict[str, Any]:
    assert state.alert is not None
    context = {
        "alert": state.alert.model_dump(),
        "severity": state.severity,
        "hypotheses": [_hyp_view(h) for h in state.hypotheses],
        "evidence": _evidence_view(state),
        "changes": state.context.get("changes", []),
        "security_notes": state.security_notes,
        "failed_fixes": state.failed_fixes,
    }
    d = structured_call(
        ctx.llm,
        purpose="diagnose",
        system=prompts.SYSTEM,
        user=prompts.with_context(prompts.DIAGNOSE, context),
        output_model=Diagnosis,
        tool_name="submit_diagnosis",
        description="Submit the root-cause diagnosis with citations.",
    )
    errors = validate_diagnosis(
        d, state.hypotheses, state.evidence, {c["id"] for c in ctx.store.changes}
    )
    upd: dict[str, Any] = {"diagnosis": d, "validation_errors": errors}
    if errors:
        upd["extra_test_rounds"] = state.extra_test_rounds + 1
        upd["events"] = event(
            state,
            "diagnose",
            "validation_failed",
            f"diagnosis {d.hypothesis_id} failed validation: {'; '.join(errors[:3])}",
        )
    else:
        upd["events"] = event(
            state,
            "diagnose",
            "diagnosis",
            f"{d.category} in {d.service} (culprit {d.culprit_change_id or 'none'}), "
            f"confidence {d.confidence:.2f}, cites {', '.join(d.cited_evidence)}",
        )
    return upd
