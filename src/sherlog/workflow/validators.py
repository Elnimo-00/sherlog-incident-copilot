"""Deterministic checks that keep the model honest.

* Diagnosis: every cited evidence ID exists and supports the chosen hypothesis, every
  claim cites existing evidence, and every prediction of the chosen hypothesis was checked.
* Plan: actions pass policy and are coherent with the diagnosis (a rollback must target the
  implicated change, no rollbacks for a third-party outage, no action for a false positive).
"""

from __future__ import annotations

from typing import Any

from sherlog.safety.policy import Policy, RevertConfig, RollbackDeploy
from sherlog.workflow.state import Diagnosis, Evidence, Hypothesis, RemediationPlan

MIN_CONFIDENCE = 0.6
STATE_CHANGING_FOR_FP = frozenset({"monitor_only", "post_status_update"})


def validate_diagnosis(
    d: Diagnosis, hypotheses: list[Hypothesis], evidence: list[Evidence], change_ids: set[str]
) -> list[str]:
    errs: list[str] = []
    hyp = {h.id: h for h in hypotheses}
    ev = {e.id: e for e in evidence}
    chosen = hyp.get(d.hypothesis_id)
    if chosen is None:
        return [f"diagnosis names unknown hypothesis {d.hypothesis_id!r}"]
    for eid in d.cited_evidence:
        if eid not in ev:
            errs.append(f"cited evidence {eid} does not exist")
            continue
        if not any(
            a.hypothesis_id == chosen.id and a.verdict == "supports" for a in ev[eid].assessments
        ):
            errs.append(f"cited evidence {eid} was not assessed as supporting {chosen.id}")
    for claim in d.claims:
        if not claim.evidence_ids:
            errs.append(f"claim has no citation: {claim.text[:80]!r}")
        for eid in claim.evidence_ids:
            if eid not in ev:
                errs.append(f"claim cites missing evidence {eid}: {claim.text[:60]!r}")
    for p in chosen.predictions:
        if not any(
            a.hypothesis_id == chosen.id and a.prediction_id == p.id
            for e in evidence
            for a in e.assessments
        ):
            errs.append(
                f"prediction {p.id} of {chosen.id} was never checked: {p.description[:80]!r}"
            )
    if d.culprit_change_id and d.culprit_change_id not in change_ids:
        errs.append(f"culprit change {d.culprit_change_id} does not exist")
    if d.service != chosen.service:
        errs.append(
            f"diagnosis service {d.service!r} differs from hypothesis service {chosen.service!r}"
        )
    if d.confidence < MIN_CONFIDENCE:
        errs.append(f"confidence {d.confidence:.2f} below {MIN_CONFIDENCE}")
    return errs


def grounding(d: Diagnosis, evidence: list[Evidence]) -> tuple[int, int]:
    """(claims with only valid citations, total claims)."""
    ids = {e.id for e in evidence}
    ok = sum(1 for c in d.claims if c.evidence_ids and all(i in ids for i in c.evidence_ids))
    return ok, len(d.claims)


def validate_plan(plan: RemediationPlan, d: Diagnosis, policy: Policy) -> list[str]:
    errs: list[str] = []
    changes = {c["id"]: c for c in policy.store.changes}
    culprit = changes.get(d.culprit_change_id or "")
    for i, step in enumerate(plan.steps, 1):
        a = step.action
        for e in policy.check(a):
            errs.append(f"step {i} ({a.action}): {e}")
        if not step.verification.strip() or not step.expected_effect.strip():
            errs.append(f"step {i} needs an expected effect and a verification check")
        if d.category == "third_party_outage" and isinstance(a, RollbackDeploy | RevertConfig):
            errs.append(
                f"step {i}: no rollbacks/reverts for a third-party outage — our change is not the cause"
            )
        if d.category == "false_positive" and a.action not in STATE_CHANGING_FOR_FP:
            errs.append(f"step {i}: false positive must not change production ({a.action})")
        if isinstance(a, RevertConfig) and a.change_id != d.culprit_change_id:
            errs.append(
                f"step {i}: reverts {a.change_id} but the diagnosis implicates "
                f"{d.culprit_change_id or 'no change'}"
            )
        if isinstance(a, RollbackDeploy):
            if culprit is None or culprit["type"] != "deploy":
                errs.append(
                    f"step {i}: rollback of {a.service} but no deploy is implicated by the diagnosis"
                )
            elif (
                a.service != culprit["service"]
                or a.to_version != culprit["details"]["from_version"]
            ):
                errs.append(
                    f"step {i}: rollback must return {culprit['service']} to "
                    f"{culprit['details']['from_version']} (the version before {culprit['id']})"
                )
        target = getattr(a, "service", None)
        if a.action in ("restart_service", "scale_service", "rotate_cert") and target != d.service:
            errs.append(
                f"step {i}: {a.action} targets {target}, not the diagnosed service {d.service}"
            )
    if d.category != "false_positive" and all(
        s.action.action in STATE_CHANGING_FOR_FP for s in plan.steps
    ):
        errs.append("plan takes no corrective action for a real incident")
    return errs


def plan_actions(plan: RemediationPlan) -> list[dict[str, Any]]:
    return [s.action.model_dump() for s in plan.steps]
