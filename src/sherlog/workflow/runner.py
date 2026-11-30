"""Start and resume incident runs.

Layout per run: runs/<run_id>/{meta.json, state.json, trace.jsonl, postmortem.md}.
LangGraph checkpoints for all runs live in runs/checkpoints.sqlite (one thread per run).
"""

from __future__ import annotations

import json
import os
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from langgraph.types import Command

from sherlog.engine.budget import Budget
from sherlog.engine.checkpoint import atomic_write, open_saver, read_snapshot, write_snapshot
from sherlog.engine.tracing import Tracer
from sherlog.llm.base import Provider
from sherlog.llm.client import LLMClient
from sherlog.safety.policy import Policy
from sherlog.sim.simulator import Simulator
from sherlog.tools.registry import ToolRegistry
from sherlog.tools.store import load_store
from sherlog.topology import Catalog, load_catalog
from sherlog.workflow.build import build_spec
from sherlog.workflow.context import RunContext
from sherlog.workflow.state import IncidentState

if TYPE_CHECKING:
    from sherlog.config import SherlogConfig
    from sherlog.executors import Executor

DEFAULT_MODEL = "claude-sonnet-5-5"


def data_dir() -> Path:
    return Path(os.environ.get("SHERLOG_DATA_DIR", "data"))


def runs_dir() -> Path:
    return Path(os.environ.get("SHERLOG_RUNS_DIR", "runs"))


def model_name() -> str:
    return os.environ.get("SHERLOG_MODEL", DEFAULT_MODEL)


def make_provider(name: str | None) -> Provider:
    choice = name or ("anthropic" if os.environ.get("ANTHROPIC_API_KEY") else "offline")
    if choice == "offline":
        from sherlog.llm.offline import OfflineProvider

        return OfflineProvider()
    if choice == "anthropic":
        from sherlog.llm.anthropic_provider import AnthropicProvider

        return AnthropicProvider(model_name(), effort=os.environ.get("SHERLOG_EFFORT", "medium"))
    raise ValueError(f"unknown provider {choice!r} (offline | anthropic)")


def resolve_target(target: str, root: Path | None = None) -> tuple[Path, dict[str, Any] | None]:
    """A scenario name/number, or a path to an alert.json (which names its scenario)."""
    root = root or data_dir()
    p = Path(target)
    if p.suffix == ".json" and p.exists():
        alert: dict[str, Any] = json.loads(p.read_text())
        return root / alert["scenario"], alert
    from sherlog.sim.scenarios import get_scenario

    return root / get_scenario(target).id, None


@dataclass
class RunResult:
    run_id: str
    status: str
    state: IncidentState
    pending: dict[str, Any] | None
    run_path: Path


def _new_id(scenario: str) -> str:
    stamp = datetime.now(tz=UTC).strftime("%Y%m%d-%H%M%S")
    return f"{scenario.split('-', 1)[0]}-{stamp}-{secrets.token_hex(2)}"


def open_incidents(root: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for snap in sorted(root.glob("*/state.json")):
        try:
            s = read_snapshot(snap)
        except (OSError, json.JSONDecodeError):
            continue
        if s.get("status") == "paused" and s.get("alert"):
            out[s["alert"]["fingerprint"]] = s["run_id"]
    return out


def _context(
    run_id: str,
    store_dir: Path,
    provider: Provider,
    path: Path,
    auto_approve: bool,
    state: IncidentState | None,
    root: Path,
    catalog: Catalog | None = None,
    executor: Executor | None = None,
) -> RunContext:
    store = load_store(str(store_dir.resolve()))
    catalog = catalog or load_catalog()
    tracer = Tracer(run_id, path / "trace.jsonl")
    budget = Budget(usage=state.usage if state else None)
    registry = ToolRegistry(
        store, catalog, tracer, budget, next_evidence=state.next_evidence if state else 1
    )
    applied = [a.action for a in state.actions] if state else []
    return RunContext(
        run_id=run_id,
        scenario_dir=store_dir,
        store=store,
        catalog=catalog,
        tracer=tracer,
        budget=budget,
        llm=LLMClient(provider, tracer, budget),
        registry=registry,
        policy=Policy(store, catalog),
        executor=executor or Simulator(store_dir, applied),
        auto_approve=auto_approve,
        open_incidents=open_incidents(root),
    )


def _drive(
    run_id: str,
    ctx: RunContext,
    path: Path,
    payload: Any,
    segment: str,
    sconf: SherlogConfig | None = None,
) -> RunResult:
    spec = build_spec()
    spec.on_step = lambda node, st: write_snapshot(path / "state.json", st)
    graph = spec.compile(ctx, open_saver(path.parent / "checkpoints.sqlite", IncidentState))
    cfg: Any = {"configurable": {"thread_id": run_id}, "recursion_limit": spec.max_steps * 2 + 10}
    with ctx.tracer.span(
        "run", run_id, segment=segment, provider=ctx.llm.provider.name, model=ctx.llm.model
    ):
        graph.invoke(payload, cfg)
    snap = graph.get_state(cfg)
    state = IncidentState.model_validate(snap.values)
    pending = None
    if snap.next:
        pending = next((i.value for t in snap.tasks for i in t.interrupts), {"run_id": run_id})
        state = state.model_copy(update={"status": "paused"})
    write_snapshot(path / "state.json", state, {"pending": pending})
    if state.postmortem_md:
        atomic_write(path / "postmortem.md", state.postmortem_md)
    if sconf is not None and sconf.notify.slack_webhook_url:
        from sherlog.notify import run_message, slack

        slack(sconf.notify.slack_webhook_url, run_message(state, pending, sconf.notify.public_url))
    return RunResult(run_id, state.status, state, pending, path)


def live_executor(
    cfg: SherlogConfig, run_id: str, path: Path, applied: list[dict[str, Any]]
) -> Executor:
    from sherlog.connectors.prometheus import fetch_metrics
    from sherlog.executors import LiveExecutor

    return LiveExecutor(
        cfg.executor.type,
        run_id,
        path / "verify",
        lambda s, e: fetch_metrics(cfg, s, e),
        url=cfg.executor.url,
        headers=cfg.executor.headers,
        timeout=cfg.executor.timeout_seconds,
        wait_seconds=cfg.verify.wait_seconds,
        window_seconds=cfg.verify.window_seconds,
        applied=applied,
    )


def start_live_run(
    alert: dict[str, Any],
    cfg: SherlogConfig,
    provider: str | None = None,
    auto_approve: bool | None = None,
    run_id: str | None = None,
    end: float | None = None,
    provider_obj: Provider | None = None,
) -> RunResult:
    """Investigate a real alert: snapshot the window from Prometheus/Loki/change log, then
    run the same workflow on it. Actions go to the configured executor."""
    from sherlog.live import build_snapshot

    root = cfg.resolve(cfg.runs_dir)
    prov = provider_obj or make_provider(provider or cfg.investigation.provider)
    stamp = datetime.now(tz=UTC).strftime("%Y%m%d-%H%M%S")
    run_id = run_id or f"{alert['service']}-{stamp}-{secrets.token_hex(2)}"
    path = root / run_id
    path.mkdir(parents=True, exist_ok=True)
    auto = cfg.investigation.auto_approve if auto_approve is None else auto_approve
    meta = {
        "run_id": run_id,
        "mode": "live",
        "config": cfg.path,
        "scenario_dir": str(path / "snapshot"),
        "provider": prov.name,
        "model": prov.model,
        "auto_approve": auto,
        "created": datetime.now(tz=UTC).isoformat(),
    }
    atomic_write(path / "meta.json", json.dumps(meta, indent=1))
    with Tracer(run_id, path / "trace.jsonl").span("snapshot", alert["service"]) as span:
        full = build_snapshot(cfg, alert, path / "snapshot", end=end)
        span.set(manifest=json.loads((path / "snapshot" / "manifest.json").read_text()))
    ctx = _context(
        run_id,
        path / "snapshot",
        prov,
        path,
        auto,
        None,
        root,
        catalog=cfg.catalog(),
        executor=live_executor(cfg, run_id, path, []),
    )
    initial = IncidentState(
        run_id=run_id, scenario_dir=str(path / "snapshot"), provider=prov.name, raw_alert=full
    )
    return _drive(run_id, ctx, path, initial, "start", cfg)


def start_run(
    target: str,
    provider: str | None = None,
    auto_approve: bool = False,
    root: Path | None = None,
    run_id: str | None = None,
    provider_obj: Provider | None = None,
) -> RunResult:
    root = root or runs_dir()
    scenario_dir, alert = resolve_target(target)
    prov = provider_obj or make_provider(provider)
    run_id = run_id or _new_id(scenario_dir.name)
    path = root / run_id
    path.mkdir(parents=True, exist_ok=True)
    meta = {
        "run_id": run_id,
        "scenario_dir": str(scenario_dir),
        "provider": prov.name,
        "model": prov.model,
        "auto_approve": auto_approve,
        "created": datetime.now(tz=UTC).isoformat(),
    }
    atomic_write(path / "meta.json", json.dumps(meta, indent=1))
    ctx = _context(run_id, scenario_dir, prov, path, auto_approve, None, root)
    initial = IncidentState(
        run_id=run_id, scenario_dir=str(scenario_dir), provider=prov.name, raw_alert=alert or {}
    )
    return _drive(run_id, ctx, path, initial, "start")


def resume_run(
    run_id: str,
    decision: str,
    note: str = "",
    by: str = "on-call",
    root: Path | None = None,
    provider_obj: Provider | None = None,
) -> RunResult:
    if decision not in ("approve", "reject"):
        raise ValueError("decision must be approve or reject")
    root = root or runs_dir()
    path = root / run_id
    meta = json.loads((path / "meta.json").read_text())
    snap = read_snapshot(path / "state.json")
    if snap.get("status") != "paused":
        raise RuntimeError(f"run {run_id} is {snap.get('status')!r}, not awaiting approval")
    state = IncidentState.model_validate({k: v for k, v in snap.items() if k != "pending"})
    prov = provider_obj or make_provider(
        meta["provider"] if meta["provider"] != "scripted" else None
    )
    cfg: SherlogConfig | None = None
    catalog: Catalog | None = None
    executor: Executor | None = None
    if meta.get("mode") == "live":
        from sherlog.config import load_config

        cfg = load_config(Path(meta["config"]))
        catalog = cfg.catalog()
        executor = live_executor(cfg, run_id, path, [a.action for a in state.actions])
    ctx = _context(
        run_id, Path(meta["scenario_dir"]), prov, path, False, state, root, catalog, executor
    )
    return _drive(
        run_id,
        ctx,
        path,
        Command(resume={"decision": decision, "note": note, "by": by}),
        "resume",
        cfg,
    )


def list_runs(root: Path | None = None) -> list[dict[str, Any]]:
    root = root or runs_dir()
    rows = []
    for snap_path in sorted(
        root.glob("*/state.json"), key=lambda p: p.stat().st_mtime, reverse=True
    ):
        try:
            s = read_snapshot(snap_path)
        except (OSError, json.JSONDecodeError):
            continue
        rows.append(
            {
                "run_id": s["run_id"],
                "status": s.get("status"),
                "severity": s.get("severity"),
                "alert": (s.get("alert") or {}).get("name"),
                "service": (s.get("alert") or {}).get("service"),
                "scenario": Path(s.get("scenario_dir", "")).name,
                "pending": s.get("pending"),
                "updated": datetime.fromtimestamp(snap_path.stat().st_mtime, tz=UTC).isoformat(),
            }
        )
    return rows
