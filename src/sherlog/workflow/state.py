"""Incident state: the single Pydantic model every node reads and updates.

`extra="forbid"` everywhere: a node returning an unknown key, or a model emitting an
unexpected field, is an error rather than silently ignored data.
"""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from sherlog.engine.budget import Usage
from sherlog.safety.policy import Action

Category = Literal[
    "bad_deploy",
    "db_pool_exhaustion",
    "memory_leak",
    "tls_cert_expired",
    "cache_stampede",
    "third_party_outage",
    "missing_index",
    "disk_full",
    "dns_config",
    "poison_message",
    "retry_storm",
    "false_positive",
    "config_change",
    "feature_flag",
    "dependency_failure",
    "capacity",
    "unknown",
]
SPECIFIC_CATEGORIES = frozenset(
    {
        "bad_deploy",
        "db_pool_exhaustion",
        "memory_leak",
        "tls_cert_expired",
        "cache_stampede",
        "third_party_outage",
        "missing_index",
        "disk_full",
        "dns_config",
        "poison_message",
        "retry_storm",
        "false_positive",
    }
)
Verdict = Literal["supports", "refutes", "neutral"]
Severity = Literal["SEV1", "SEV2", "SEV3", "SEV4"]


class _M(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Alert(_M):
    id: str
    fingerprint: str
    name: str
    status: str
    source: str
    service: str
    metric: str
    op: Literal[">", "<"]
    threshold: float
    value: float
    fired_at: str
    summary: str
    labels: dict[str, str] = Field(default_factory=dict)
    data_until: str
    scenario: str


# ---------------------------------------------------------------- hypotheses & evidence
class PredictionDraft(_M):
    description: str = Field(
        description="Observable consequence: 'if true we should see X in logs/metrics'"
    )
    check: str = Field(
        description="Which tool/query would check it, e.g. 'top_log_patterns checkout'"
    )


class HypothesisDraft(_M):
    statement: str
    category: Category
    service: str = Field(description="Service where the root cause lives")
    change_id: str | None = Field(None, description="Suspected change ID from get_changes, if any")
    predictions: list[PredictionDraft] = Field(min_length=1, max_length=4)
    tests: list[str] = Field(min_length=1, max_length=6, description="Tool calls to run")
    prior: float = Field(ge=0, le=1)


class HypothesisSet(_M):
    hypotheses: list[HypothesisDraft] = Field(min_length=2, max_length=4)
    reasoning: str = ""


class Prediction(_M):
    id: str
    description: str
    check: str


class Hypothesis(_M):
    id: str
    statement: str
    category: Category
    service: str
    change_id: str | None = None
    predictions: list[Prediction]
    tests: list[str]
    prior: float
    confidence: float
    status: Literal["open", "supported", "rejected"] = "open"
    rejection_reason: str | None = None
    confidence_history: list[float] = Field(default_factory=list)
    added_round: int = 1


class Assessment(_M):
    hypothesis_id: str
    prediction_id: str | None = None
    verdict: Verdict
    note: str = ""


class Evidence(_M):
    id: str
    tool: str
    query: dict[str, Any]
    start: str | None = None
    end: str | None = None
    excerpt: str
    round: int
    observed_at: str | None = None  # when the signal itself appeared in the data
    assessments: list[Assessment] = Field(default_factory=list)


class AssessmentDraft(_M):
    evidence_id: str
    hypothesis_id: str
    prediction_id: str | None = None
    verdict: Verdict
    note: str = Field("", max_length=400)


class ConfidenceUpdate(_M):
    hypothesis_id: str
    confidence: float = Field(ge=0, le=1)
    reason: str = ""
    reject: bool = False


class TestFindings(_M):
    assessments: list[AssessmentDraft]
    confidence_updates: list[ConfidenceUpdate]
    new_hypotheses: list[HypothesisDraft] = Field(default_factory=list, max_length=2)
    security_notes: list[str] = Field(
        default_factory=list, description="e.g. prompt-injection attempts seen in logs"
    )


# ---------------------------------------------------------------- diagnosis
class Rejected(_M):
    hypothesis_id: str
    reason: str


class Claim(_M):
    text: str
    evidence_ids: list[str]


class Diagnosis(_M):
    hypothesis_id: str
    root_cause: str
    category: Category
    service: str
    culprit_change_id: str | None = None
    contributing_factors: list[str] = Field(default_factory=list)
    confidence: float = Field(ge=0, le=1)
    cited_evidence: list[str] = Field(min_length=1)
    rejected: list[Rejected] = Field(default_factory=list)
    claims: list[Claim] = Field(min_length=1)


# ---------------------------------------------------------------- remediation
class PlanStep(_M):
    action: Action
    risk: Literal["low", "medium", "high"]
    rationale: str
    expected_effect: str
    verification: str


class RemediationPlan(_M):
    summary: str
    steps: list[PlanStep] = Field(min_length=1, max_length=5)


class CriticVerdict(_M):
    addresses_root_cause: bool
    risky_or_irreversible: list[str] = Field(default_factory=list)
    concerns: list[str] = Field(default_factory=list)
    approve: bool


class Review(_M):
    approved: bool
    deterministic_failures: list[str] = Field(default_factory=list)
    critic: CriticVerdict | None = None


class ProposedAction(_M):
    """Audit log of every action a model proposed, including ones policy rejected."""

    revision: int
    action: dict[str, Any]
    allowed: bool
    reason: str = ""


class Approval(_M):
    decision: Literal["approve", "reject", "not_required"]
    by: str
    note: str = ""
    at: str


class ActionResult(_M):
    action: dict[str, Any]
    ok: bool
    message: str
    at: str


class Check(_M):
    service: str
    metric: str
    op: str
    threshold: float
    value: float
    ok: bool


class Verification(_M):
    recovered: bool
    checks: list[Check]
    at: str
    note: str = ""


class Event(_M):
    at: str
    node: str
    kind: str
    message: str


class IncidentState(_M):
    run_id: str
    scenario_dir: str
    provider: str = "offline"
    status: Literal["open", "paused", "resolved", "escalated", "duplicate", "closed"] = "open"
    alert: Alert | None = None
    raw_alert: dict[str, Any] = Field(default_factory=dict)
    duplicate_of: str | None = None
    redactions: dict[str, int] = Field(default_factory=dict)
    severity: Severity | None = None
    severity_reason: str = ""
    blast_radius: dict[str, list[str]] = Field(default_factory=dict)
    context: dict[str, Any] = Field(default_factory=dict)
    round: int = 0
    hypotheses: list[Hypothesis] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    new_hypotheses_added: int = 0
    security_notes: list[str] = Field(default_factory=list)
    test_rounds: int = 0
    cycle_test_rounds: int = 0  # test rounds since the last hypothesize
    extra_test_rounds: int = 0
    diagnosis: Diagnosis | None = None
    validation_errors: list[str] = Field(default_factory=list)
    plan: RemediationPlan | None = None
    plan_revisions: int = 0
    review_feedback: list[str] = Field(default_factory=list)
    review: Review | None = None
    proposed_actions: list[ProposedAction] = Field(default_factory=list)
    approval: Approval | None = None
    actions: list[ActionResult] = Field(default_factory=list)
    verification: Verification | None = None
    verify_failures: int = 0
    failed_fixes: list[str] = Field(default_factory=list)
    escalation: dict[str, Any] = Field(default_factory=dict)
    postmortem_md: str = ""
    slack_update: str = ""
    events: list[Event] = Field(default_factory=list)
    usage: Usage = Field(default_factory=Usage)
    next_evidence: int = 1
    error: str | None = None
    steps: int = 0
