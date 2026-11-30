"""A thin, declarative layer over LangGraph.

LangGraph gives us the runtime: checkpointing after every step, `interrupt()` / resume,
recursion limits. This module adds the guarantees the incident workflow needs on top:

* nodes are plain functions ``(state, ctx) -> dict`` with no LangGraph imports;
* every update is merged and validated through the Pydantic state model, and unknown
  keys are rejected;
* every edge is error-aware: a node that raises sets ``state.error`` and the run is
  routed to the error node (fail safe to a human);
* routers declare their destinations and an undeclared return value is an error;
* the graph is validated (reachability, dangling edges, terminals) before LangGraph
  compiles it, and a Mermaid diagram is generated from the same spec.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, Generic, TypeVar, get_args, get_origin

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.errors import GraphBubbleUp
from langgraph.graph import END, StateGraph
from langgraph.graph.state import CompiledStateGraph
from pydantic import BaseModel

S = TypeVar("S", bound=BaseModel)
NodeFn = Callable[[Any, Any], dict[str, Any]]
Router = Callable[[Any], str]


class GraphError(ValueError):
    """The workflow spec is invalid (raised before anything runs)."""


class StateUpdateError(ValueError):
    """A node returned keys that are not fields of the state model."""


class MaxStepsExceeded(RuntimeError):
    pass


@dataclass
class WorkflowSpec(Generic[S]):
    state_cls: type[S]
    entry: str
    error_node: str
    terminals: set[str]
    max_steps: int = 60
    nodes: dict[str, NodeFn] = field(default_factory=dict)
    edges: dict[str, str] = field(default_factory=dict)
    routers: dict[str, tuple[Router, tuple[str, ...]]] = field(default_factory=dict)
    # Called after every successful node with (node name, merged state) - used for JSON snapshots.
    on_step: Callable[[str, S], None] | None = None

    # -- construction -------------------------------------------------------
    def add_node(self, name: str, fn: NodeFn) -> None:
        if name in self.nodes:
            raise GraphError(f"duplicate node {name!r}")
        self.nodes[name] = fn

    def add_edge(self, src: str, dst: str) -> None:
        if src in self.edges or src in self.routers:
            raise GraphError(f"node {src!r} already has an outgoing edge")
        self.edges[src] = dst

    def add_router(self, src: str, fn: Router, destinations: tuple[str, ...]) -> None:
        if src in self.edges or src in self.routers:
            raise GraphError(f"node {src!r} already has an outgoing edge")
        if not destinations:
            raise GraphError(f"router on {src!r} declares no destinations")
        self.routers[src] = (fn, destinations)

    # -- validation ---------------------------------------------------------
    def successors(self, name: str) -> tuple[str, ...]:
        if name in self.edges:
            return (self.edges[name],)
        if name in self.routers:
            return self.routers[name][1]
        return ()

    def validate(self) -> None:
        for required in ("error", "steps"):
            if required not in self.state_cls.model_fields:
                raise GraphError(f"state model must define {required!r}")
        names = set(self.nodes)
        for special in (self.entry, self.error_node, *self.terminals):
            if special not in names:
                raise GraphError(f"node {special!r} is referenced but not defined")
        for src in names:
            succ = self.successors(src)
            if src in self.terminals:
                if succ:
                    raise GraphError(f"terminal node {src!r} must not have outgoing edges")
                continue
            if not succ:
                raise GraphError(f"non-terminal node {src!r} has no outgoing edge")
            for dst in succ:
                if dst not in names:
                    raise GraphError(f"edge {src!r} -> {dst!r} points to an unknown node")
        for src in (*self.edges, *self.routers):
            if src not in names:
                raise GraphError(f"edge from unknown node {src!r}")
        seen, frontier = {self.entry}, [self.entry]
        while frontier:
            for dst in self.successors(frontier.pop()):
                if dst not in seen:
                    seen.add(dst)
                    frontier.append(dst)
        unreachable = names - seen - {self.error_node}
        if unreachable:
            raise GraphError(f"unreachable nodes: {sorted(unreachable)}")

    # -- node wrapping ----------------------------------------------------------
    def _wrap(self, name: str, fn: NodeFn, ctx: Any) -> Callable[[S], dict[str, Any]]:
        fields = set(self.state_cls.model_fields)

        def run(state: S) -> dict[str, Any]:
            steps = int(getattr(state, "steps", 0))
            span = (
                ctx.tracer.span("node", name)
                if ctx is not None and hasattr(ctx, "tracer")
                else None
            )
            try:
                if span is not None:
                    span.__enter__()
                if steps >= self.max_steps and name != self.error_node:
                    raise MaxStepsExceeded(f"max_steps={self.max_steps} reached before {name!r}")
                update = fn(state, ctx)
                if not isinstance(update, dict):
                    raise StateUpdateError(
                        f"node {name!r} returned {type(update).__name__}, not dict"
                    )
                extras = getattr(ctx, "state_extras", None)
                if callable(extras):  # e.g. budget usage, so it survives checkpoint/resume
                    update = {**extras(), **update}
                unknown = set(update) - fields
                if unknown:
                    raise StateUpdateError(
                        f"node {name!r} returned unknown state keys {sorted(unknown)}"
                    )
                merged = self.state_cls.model_validate({**state.model_dump(), **update})
                out = {k: getattr(merged, k) for k in update}
                out["steps"] = steps + 1
                if self.on_step is not None:
                    self.on_step(name, merged.model_copy(update={"steps": steps + 1}))
                if span is not None:
                    span.__exit__(None, None, None)
                return out
            except GraphBubbleUp:  # interrupt(): pause, not failure
                if span is not None:
                    span.set(status="interrupted")
                    span.__exit__(None, None, None)
                raise
            except Exception as exc:
                if span is not None:
                    span.set(status="error", error=f"{type(exc).__name__}: {exc}")
                    span.__exit__(None, None, None)
                if name == self.error_node:
                    raise
                return {"error": f"{name}: {type(exc).__name__}: {exc}", "steps": steps + 1}

        run.__name__ = name
        return run

    def _edge_fn(self, src: str) -> tuple[Callable[[S], str], list[str]]:
        err = self.error_node
        if src in self.edges:
            dst = self.edges[src]

            def fixed(state: S) -> str:
                return err if getattr(state, "error", None) else dst

            return fixed, sorted({dst, err})
        fn, dests = self.routers[src]

        def routed(state: S) -> str:
            if getattr(state, "error", None):
                return err
            choice = fn(state)
            if choice not in dests:
                raise GraphError(f"router on {src!r} returned undeclared destination {choice!r}")
            return choice

        return routed, sorted({*dests, err})

    # -- compile ------------------------------------------------------------
    def compile(
        self, ctx: Any, checkpointer: BaseCheckpointSaver[Any] | None = None
    ) -> CompiledStateGraph[Any, Any, Any, Any]:
        self.validate()
        g: StateGraph[Any, Any, Any, Any] = StateGraph(self.state_cls)
        for name, fn in self.nodes.items():
            g.add_node(name, self._wrap(name, fn, ctx))  # type: ignore[call-overload]
        g.set_entry_point(self.entry)
        for src in self.nodes:
            if src in self.terminals:
                g.add_edge(src, END)
                continue
            fn_, dests = self._edge_fn(src)
            if src == self.error_node:
                dests = [d for d in dests if d != src] or dests
            g.add_conditional_edges(src, fn_, dests)
        return g.compile(checkpointer=checkpointer)

    # -- docs ---------------------------------------------------------------
    def mermaid(self) -> str:
        lines = ["flowchart TD"]
        for name in self.nodes:
            shape = f"(({name}))" if name in self.terminals else f"[{name}]"
            lines.append(f"    {_mid(name)}{shape}")
        for src, dst in self.edges.items():
            lines.append(f"    {_mid(src)} --> {_mid(dst)}")
        for src, (fn, dests) in self.routers.items():
            label = (fn.__doc__ or "").strip().splitlines()
            for dst in dests:
                tag = _route_label(label, dst)
                arrow = f" -->|{tag}| " if tag else " -.-> "
                lines.append(f"    {_mid(src)}{arrow}{_mid(dst)}")
        lines.append(f"    ANY{{{{any node raises}}}} -.-> {_mid(self.error_node)}")
        return "\n".join(lines)


def _mid(name: str) -> str:
    return name.replace("-", "_")


def _route_label(doc_lines: list[str], dst: str) -> str:
    """Routers document their branches as lines like ``dst: condition``."""
    for line in doc_lines:
        key, _, cond = line.strip().partition(":")
        if key.strip() == dst and cond.strip():
            return cond.strip().replace("|", "/")
    return ""


def _iter_models(tp: Any, seen: set[type[BaseModel]]) -> Iterator[type[BaseModel]]:
    if isinstance(tp, type) and issubclass(tp, BaseModel):
        if tp in seen:
            return
        seen.add(tp)
        yield tp
        for f in tp.model_fields.values():
            yield from _iter_models(f.annotation, seen)
        return
    if get_origin(tp) is not None:
        for arg in get_args(tp):
            yield from _iter_models(arg, seen)


def serializer_for(state_cls: type[BaseModel]) -> JsonPlusSerializer:
    """Checkpoint serializer that explicitly allow-lists only our own state models."""
    allowed = [(m.__module__, m.__name__) for m in _iter_models(state_cls, set())]
    return JsonPlusSerializer(allowed_msgpack_modules=allowed)
