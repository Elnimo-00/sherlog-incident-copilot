from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from langgraph.types import Command, interrupt
from pydantic import BaseModel, ConfigDict

from sherlog.engine.budget import Budget, BudgetExceeded
from sherlog.engine.checkpoint import atomic_write, open_saver
from sherlog.engine.graph import GraphError, WorkflowSpec
from sherlog.engine.tracing import Tracer, read_trace, totals


class Item(BaseModel):
    x: int


class S(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: list[str] = []
    items: list[Item] = []
    n: int = 0
    decision: str | None = None
    error: str | None = None
    steps: int = 0


class Ctx:
    def __init__(self, tmp: Path | None = None) -> None:
        self.tracer = Tracer("t", tmp / "trace.jsonl" if tmp else None)


def visit(name: str) -> Any:
    def fn(state: S, ctx: Any) -> dict[str, Any]:
        return {"path": [*state.path, name]}

    return fn


def build(**overrides: Any) -> WorkflowSpec[S]:
    spec: WorkflowSpec[S] = WorkflowSpec(
        S, entry="a", error_node="escalate", terminals={"done", "escalate"}, max_steps=20
    )
    spec.add_node("a", overrides.get("a", visit("a")))
    spec.add_node(
        "loop", overrides.get("loop", lambda s, c: {"n": s.n + 1, "path": [*s.path, "loop"]})
    )
    spec.add_node("done", visit("done"))
    spec.add_node("escalate", visit("escalate"))
    spec.add_edge("a", "loop")

    def again(state: S) -> str:
        """loop: n < 3
        done: n >= 3"""
        return overrides.get("router", lambda s: "loop" if s.n < 3 else "done")(state)  # type: ignore[no-any-return]

    spec.add_router("loop", again, ("loop", "done"))
    return spec


def run(spec: WorkflowSpec[S], **kw: Any) -> dict[str, Any]:
    g = spec.compile(Ctx())
    out: dict[str, Any] = g.invoke(S(), {"recursion_limit": 100, **kw})
    return out


def test_router_loops_then_finishes() -> None:
    out = run(build())
    assert out["path"] == ["a", "loop", "loop", "loop", "done"]
    assert out.get("error") is None


def test_node_exception_routes_to_escalate() -> None:
    def boom(state: S, ctx: Any) -> dict[str, Any]:
        raise RuntimeError("disk on fire")

    out = run(build(a=boom))
    assert out["path"] == ["escalate"]
    assert "disk on fire" in out["error"]


def test_unknown_state_key_is_an_error() -> None:
    out = run(build(a=lambda s, c: {"nope": 1}))
    assert out["path"] == ["escalate"]
    assert "unknown state keys" in out["error"]


def test_invalid_value_is_an_error() -> None:
    out = run(build(a=lambda s, c: {"n": "not-an-int"}))
    assert out["path"] == ["escalate"]
    assert "validation error" in out["error"]


def test_router_undeclared_destination_escalates() -> None:
    # The router raising is caught by LangGraph as a task error; our wrapper surfaces it.
    spec = build(router=lambda s: "elsewhere")
    with pytest.raises(GraphError, match="undeclared destination"):
        run(spec)


def test_max_steps_guard() -> None:
    spec = build(router=lambda s: "loop")
    spec.max_steps = 6
    out = run(spec)
    assert out["path"][-1] == "escalate"
    assert "max_steps" in out["error"]


def test_validation_rejects_bad_graphs() -> None:
    spec = build()
    spec.add_node("orphan", visit("orphan"))
    spec.add_edge("orphan", "done")
    with pytest.raises(GraphError, match="unreachable"):
        spec.validate()

    spec = build()
    spec.edges["a"] = "missing"
    with pytest.raises(GraphError, match="unknown node"):
        spec.validate()

    spec = build()
    spec.edges["done"] = "a"
    with pytest.raises(GraphError, match="terminal"):
        spec.validate()

    spec = build()
    with pytest.raises(GraphError, match="already has an outgoing edge"):
        spec.add_edge("a", "done")


def test_interrupt_and_resume_across_processes(tmp_path: Path) -> None:
    def gate(state: S, ctx: Any) -> dict[str, Any]:
        decision = interrupt({"question": "approve?"})
        return {
            "decision": decision,
            "items": [*state.items, Item(x=1)],
            "path": [*state.path, "gate"],
        }

    def make() -> WorkflowSpec[S]:
        spec: WorkflowSpec[S] = WorkflowSpec(
            S, entry="a", error_node="escalate", terminals={"done", "escalate"}
        )
        spec.add_node("a", visit("a"))
        spec.add_node("gate", gate)
        spec.add_node("done", visit("done"))
        spec.add_node("escalate", visit("escalate"))
        spec.add_edge("a", "gate")
        spec.add_router(
            "gate",
            lambda s: "done" if s.decision == "approve" else "escalate",
            ("done", "escalate"),
        )
        return spec

    db = tmp_path / "ck.sqlite"
    cfg: Any = {"configurable": {"thread_id": "run-1"}}
    g1 = make().compile(Ctx(tmp_path), open_saver(db, S))
    first = g1.invoke(S(), cfg)
    assert "__interrupt__" in first
    assert g1.get_state(cfg).next == ("gate",)

    # brand-new graph + saver, as a separate `sherlog resume` process would build
    g2 = make().compile(Ctx(tmp_path), open_saver(db, S))
    out = g2.invoke(Command(resume="approve"), cfg)
    assert out["path"] == ["a", "gate", "done"]
    assert out["items"] == [Item(x=1)]

    cfg2: Any = {"configurable": {"thread_id": "run-2"}}
    g1.invoke(S(), cfg2)
    out2 = g2.invoke(Command(resume="reject"), cfg2)
    assert out2["path"][-1] == "escalate"

    spans = read_trace(tmp_path / "trace.jsonl")
    assert any(r["attrs"].get("status") == "interrupted" for r in spans)


def test_mermaid_from_spec() -> None:
    m = build().mermaid()
    assert m.startswith("flowchart TD")
    assert "loop -->|n < 3| loop" in m
    assert "-.-> escalate" in m


def test_budget_limits() -> None:
    b = Budget(max_llm_calls=2, max_tool_calls=1, max_tokens=100)
    b.charge_llm(10)
    b.charge_tool()
    with pytest.raises(BudgetExceeded):
        b.charge_tool()
    with pytest.raises(BudgetExceeded):
        b.charge_llm(200)


def test_tracer_nesting_and_totals(tmp_path: Path) -> None:
    t = Tracer("r", tmp_path / "t.jsonl")
    with t.span("run", "r"), t.span("node", "n"):
        with t.span("llm", "call") as s:
            s.set(input_tokens=10, output_tokens=5, cost_usd=0.01)
        with t.span("tool", "search_logs") as s:
            s.set(cached=True)
    recs = read_trace(tmp_path / "t.jsonl")
    by = {r["name"]: r for r in recs}
    assert by["call"]["parent_id"] == by["n"]["span_id"]
    assert by["n"]["parent_id"] == by["r"]["span_id"]
    tot = totals(recs)
    assert tot["llm_calls"] == 1 and tot["input_tokens"] == 10 and tot["cached_tool_calls"] == 1


def test_atomic_write_replaces(tmp_path: Path) -> None:
    p = tmp_path / "x.json"
    atomic_write(p, "one")
    atomic_write(p, "two")
    assert p.read_text() == "two"
    assert list(tmp_path.iterdir()) == [p]
