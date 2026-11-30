"""Per-run dependencies handed to every node (the `ctx` in `node(state, ctx)`)."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sherlog.engine.budget import Budget
from sherlog.engine.tracing import Tracer
from sherlog.llm.client import LLMClient
from sherlog.safety.policy import Policy
from sherlog.sim.simulator import Simulator
from sherlog.tools.registry import ToolRegistry
from sherlog.tools.store import ScenarioStore
from sherlog.topology import Catalog


@dataclass
class RunContext:
    run_id: str
    scenario_dir: Path
    store: ScenarioStore
    catalog: Catalog
    tracer: Tracer
    budget: Budget
    llm: LLMClient
    registry: ToolRegistry
    policy: Policy
    simulator: Simulator
    auto_approve: bool = False
    approver: str = "on-call"
    # fingerprint -> run_id of incidents that are still open (paused awaiting approval)
    open_incidents: dict[str, str] = field(default_factory=dict)
    max_tool_calls_per_round: int = 14
    max_extra_test_rounds: int = 1
    max_plan_revisions: int = 2
    max_new_hypotheses: int = 2

    def state_extras(self) -> dict[str, Any]:
        return {"usage": self.budget.usage.model_copy(), "next_evidence": self.registry.next_id}
