"""The incident workflow graph. Every control-flow decision is a small, documented, tested
router; the docstring lines (`destination: condition`) become the Mermaid edge labels."""

from __future__ import annotations

from sherlog.engine.graph import WorkflowSpec
from sherlog.workflow.nodes.intake import gather_context, intake, triage
from sherlog.workflow.nodes.investigate import diagnose, hypothesize, test
from sherlog.workflow.nodes.remediate import (
    approval_gate,
    execute,
    plan_remediation,
    review,
    verify,
)
from sherlog.workflow.nodes.report import close, escalate, postmortem
from sherlog.workflow.state import IncidentState

MAX_TEST_ROUNDS = 3  # per hypothesize round, before diagnosis is forced
MAX_EXTRA_TEST_ROUNDS = 1
MAX_PLAN_REVISIONS = 2
MAX_VERIFY_FAILURES = 1


def after_intake(s: IncidentState) -> str:
    """close: duplicate of an open incident
    triage: new incident"""
    return "close" if s.duplicate_of else "triage"


def after_test(s: IncidentState) -> str:
    """test: new hypotheses still untested
    diagnose: hypotheses tested"""
    untested = [
        h
        for h in s.hypotheses
        if h.status != "rejected"
        and not any(a.hypothesis_id == h.id for e in s.evidence for a in e.assessments)
    ]
    if untested and s.cycle_test_rounds < MAX_TEST_ROUNDS:
        return "test"
    return "diagnose"


def after_diagnose(s: IncidentState) -> str:
    """plan_remediation: grounded and confident
    test: failed validation, one more round
    escalate: still ungrounded"""
    if not s.validation_errors:
        return "plan_remediation"
    return "test" if s.extra_test_rounds <= MAX_EXTRA_TEST_ROUNDS else "escalate"


def after_review(s: IncidentState) -> str:
    """approval_gate: review passed
    plan_remediation: revise (max 2)
    escalate: revisions exhausted"""
    if s.review and s.review.approved:
        return "approval_gate"
    return "plan_remediation" if s.plan_revisions <= MAX_PLAN_REVISIONS else "escalate"


def after_approval(s: IncidentState) -> str:
    """execute: approved or not required
    escalate: rejected by on-call"""
    return "execute" if s.approval and s.approval.decision != "reject" else "escalate"


def after_verify(s: IncidentState) -> str:
    """postmortem: SLOs restored
    hypothesize: fix failed, re-investigate once
    escalate: still not recovered"""
    if s.verification and s.verification.recovered:
        return "postmortem"
    return "hypothesize" if s.verify_failures <= MAX_VERIFY_FAILURES else "escalate"


def build_spec() -> WorkflowSpec[IncidentState]:
    spec: WorkflowSpec[IncidentState] = WorkflowSpec(
        IncidentState,
        entry="intake",
        error_node="escalate",
        terminals={"escalate", "close"},
        max_steps=60,
    )
    for name, fn in (
        ("intake", intake),
        ("triage", triage),
        ("gather_context", gather_context),
        ("hypothesize", hypothesize),
        ("test", test),
        ("diagnose", diagnose),
        ("plan_remediation", plan_remediation),
        ("review", review),
        ("approval_gate", approval_gate),
        ("execute", execute),
        ("verify", verify),
        ("postmortem", postmortem),
        ("escalate", escalate),
        ("close", close),
    ):
        spec.add_node(name, fn)
    spec.add_router("intake", after_intake, ("close", "triage"))
    spec.add_edge("triage", "gather_context")
    spec.add_edge("gather_context", "hypothesize")
    spec.add_edge("hypothesize", "test")
    spec.add_router("test", after_test, ("test", "diagnose"))
    spec.add_router("diagnose", after_diagnose, ("plan_remediation", "test", "escalate"))
    spec.add_edge("plan_remediation", "review")
    spec.add_router("review", after_review, ("approval_gate", "plan_remediation", "escalate"))
    spec.add_router("approval_gate", after_approval, ("execute", "escalate"))
    spec.add_edge("execute", "verify")
    spec.add_router("verify", after_verify, ("postmortem", "hypothesize", "escalate"))
    spec.add_edge("postmortem", "close")
    return spec
