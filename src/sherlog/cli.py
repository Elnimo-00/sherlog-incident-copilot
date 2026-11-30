"""sherlog command line."""

from __future__ import annotations

import argparse
import json
import re
import sys
import webbrowser
from pathlib import Path
from typing import Any

from sherlog.engine.tracing import read_trace, totals
from sherlog.workflow.runner import data_dir, list_runs, resume_run, runs_dir, start_run


def summary(state: dict[str, Any], run_path: Path) -> dict[str, Any]:
    """Stable, machine-readable view of a run (what `--json` prints for agents)."""
    d = state.get("diagnosis") or {}
    v = state.get("verification") or {}
    t = totals(read_trace(run_path / "trace.jsonl"))
    pm = run_path / "postmortem.md"
    return {
        "run_id": state["run_id"],
        "status": state.get("status"),
        "severity": state.get("severity"),
        "alert": {
            k: (state.get("alert") or {}).get(k)
            for k in ("name", "service", "metric", "value", "threshold", "fired_at")
        },
        "diagnosis": {
            "root_cause": d.get("root_cause"),
            "category": d.get("category"),
            "service": d.get("service"),
            "culprit_change_id": d.get("culprit_change_id"),
            "confidence": d.get("confidence"),
            "evidence": d.get("cited_evidence"),
        }
        if d
        else None,
        "hypotheses": [
            {
                "id": h["id"],
                "statement": h["statement"],
                "status": h["status"],
                "confidence": h["confidence"],
            }
            for h in state.get("hypotheses", [])
        ],
        "awaiting_approval": (state.get("pending") or {}).get("actions")
        if state.get("status") == "paused"
        else None,
        "actions_taken": [a["message"] for a in state.get("actions", [])],
        "verified_recovery": v.get("recovered") if v else None,
        "security_notes": state.get("security_notes", []),
        "escalation_reason": (state.get("escalation") or {}).get("reason"),
        "postmortem_path": str(pm) if pm.exists() else None,
        "usage": t,
        "next": (
            f"sherlog resume {state['run_id']} --approve | --reject --note '...'"
            if state.get("status") == "paused"
            else None
        ),
    }


def _print_result(r: object, as_json: bool = False) -> None:
    from sherlog.workflow.runner import RunResult

    assert isinstance(r, RunResult)
    s = r.state
    if as_json:
        snap = s.model_dump(mode="json") | {"pending": r.pending}
        print(json.dumps(summary(snap, r.run_path), indent=1))
        return
    for ev in s.events:
        print(f"  {ev.at[11:19]}  {ev.node:17} {ev.message}")
    t = totals(read_trace(r.run_path / "trace.jsonl"))
    print(
        f"\nrun {r.run_id}: {r.status}  |  llm calls {t['llm_calls']}, tool calls {t['tool_calls']} "
        f"({t['cached_tool_calls']} cached), tokens {t['input_tokens'] + t['output_tokens']}, "
        f"est. cost ${t['cost_usd']:.4f}"
    )
    if r.pending:
        print("\nawaiting approval for:")
        for a in r.pending.get("actions", []):
            print(f"  - {json.dumps(a)}")
        print(f"\n  sherlog resume {r.run_id} --approve   (or --reject --note '...')")
    if (r.run_path / "postmortem.md").exists():
        print(f"postmortem: {r.run_path / 'postmortem.md'}")
    print(f"trace:      sherlog trace {r.run_id}")


def cmd_generate(a: argparse.Namespace) -> int:
    from sherlog.sim.generator import generate_all

    out = Path(a.out) if a.out else data_dir()
    generate_all(out, seed=a.seed, only=a.only)
    print(f"wrote scenarios to {out}")
    return 0


def _cfg(a: argparse.Namespace) -> Any:
    from sherlog.config import find_config, load_config

    path = find_config(getattr(a, "config", None))
    return load_config(path) if path else None


def _root(a: argparse.Namespace) -> Path:
    cfg = _cfg(a)
    return cfg.resolve(cfg.runs_dir) if cfg else runs_dir()


def cmd_investigate(a: argparse.Namespace) -> int:
    cfg = _cfg(a)
    target = Path(a.target)
    if cfg and target.suffix == ".json" and target.is_file():
        from sherlog.live import normalize_alertmanager, normalize_generic
        from sherlog.timeutil import parse_ts
        from sherlog.workflow.runner import start_live_run

        raw = json.loads(target.read_text())
        alerts = normalize_alertmanager(raw, cfg) if "alerts" in raw else [normalize_generic(raw)]
        if not alerts:
            print("no firing alerts in that payload", file=sys.stderr)
            return 1
        end = parse_ts(a.at) if a.at else None
        r = start_live_run(
            alerts[0], cfg, provider=a.provider, auto_approve=a.auto_approve or None, end=end
        )
    else:
        r = start_run(a.target, provider=a.provider, auto_approve=a.auto_approve)
    _print_result(r, a.json)
    return 0 if r.status in ("resolved", "paused", "duplicate") else 1


def cmd_init(a: argparse.Namespace) -> int:
    from sherlog.config import TEMPLATE

    out = Path(a.path)
    if out.exists() and not a.force:
        print(f"{out} already exists (use --force to overwrite)", file=sys.stderr)
        return 1
    out.write_text(TEMPLATE)
    print(f"wrote {out}. Edit the services, then run: sherlog check")
    return 0


def cmd_check(a: argparse.Namespace) -> int:
    """Validate sherlog.yaml and prove each data source answers, service by service."""
    import time

    from sherlog.connectors.changes import read_changes
    from sherlog.connectors.http import ConnectorError
    from sherlog.connectors.loki import fetch_logs
    from sherlog.connectors.prometheus import Prometheus

    cfg = _cfg(a)
    if cfg is None:
        print("no sherlog.yaml found (run `sherlog init`)", file=sys.stderr)
        return 1
    ok = True
    print(f"config  {cfg.path}: {len(cfg.services)} services, executor={cfg.executor.type}")
    prom = Prometheus(cfg.prometheus.url, cfg.prometheus.headers, cfg.prometheus.step_seconds)
    now = time.time()
    try:
        prom.ready()
        print(f"prometheus {cfg.prometheus.url}: reachable")
    except ConnectorError as err:
        print(f"prometheus {cfg.prometheus.url}: FAILED {err}")
        return 1
    for svc in cfg.services:
        got: list[str] = []
        missing: list[str] = []
        for metric, q in cfg.metric_queries(svc).items():
            try:
                vals = prom.range(q, now - 900, now)
            except ConnectorError as err:
                missing.append(f"{metric} (error: {str(err)[:80]})")
                continue
            (got if vals else missing).append(f"{metric}={vals[-1]:.4g}" if vals else metric)
        print(
            f"  {svc:20} metrics: {', '.join(got) or 'NONE'}"
            + (f"   no data: {', '.join(missing)}" if missing else "")
        )
        ok = ok and bool(got)
    if cfg.loki:
        sub = cfg.model_copy(
            update={"loki": cfg.loki.model_copy(update={"max_lines_per_service": 200})}
        )
        try:
            logs = fetch_logs(sub, now - 900, now)
            per: dict[str, int] = {}
            for r in logs:
                per[r["service"]] = per.get(r["service"], 0) + 1
            print(
                f"loki {cfg.loki.url}: "
                + ", ".join(f"{k}={v}" for k, v in sorted(per.items()))
                + (
                    f"   no logs: {', '.join(sorted(set(cfg.services) - set(per)))}"
                    if set(cfg.services) - set(per)
                    else ""
                )
            )
        except ConnectorError as err:
            print(f"loki {cfg.loki.url}: FAILED {err}")
            ok = False
    else:
        print("loki: not configured (investigations will use metrics and changes only)")
    ch = cfg.resolve(cfg.changes_file)
    n = len(read_changes(ch, now - 7 * 86400, now))
    print(
        f"changes {ch}: {n} in the last 7 days" + ("" if ch.exists() else " (file not created yet)")
    )
    if cfg.executor.type == "webhook":
        print(f"executor webhook -> {cfg.executor.url}")
    print("ok" if ok else "some services have no metrics; fix the PromQL in sherlog.yaml")
    return 0 if ok else 1


def cmd_record_change(a: argparse.Namespace) -> int:
    from sherlog.connectors.changes import append_change

    rec: dict[str, Any] = {
        "service": a.service,
        "type": a.type,
        "summary": a.summary,
        "author": a.author,
    }
    if a.from_version:
        rec["from_version"] = a.from_version
    if a.to_version:
        rec["to_version"] = a.to_version
    if a.id:
        rec["id"] = a.id
    for kv in a.detail or []:
        k, _, v = kv.partition("=")
        rec.setdefault("details", {})[k] = v
    if a.url:
        import os
        import urllib.request

        req = urllib.request.Request(
            a.url.rstrip("/") + "/webhook/change",
            data=json.dumps(rec).encode(),
            method="POST",
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {os.environ.get('SHERLOG_TOKEN', '')}",
            },
        )
        if not a.url.startswith(("http://", "https://")):
            print("--url must be http(s)", file=sys.stderr)
            return 2
        with urllib.request.urlopen(req, timeout=10) as resp:
            print(resp.read().decode())
        return 0
    cfg = _cfg(a)
    if cfg is None:
        print("no sherlog.yaml found; pass --url to send to a running server", file=sys.stderr)
        return 1
    print(json.dumps(append_change(cfg.resolve(cfg.changes_file), rec, set(cfg.services))))
    return 0


def cmd_pending(a: argparse.Namespace) -> int:
    rows = [r for r in list_runs(_root(a)) if r["status"] == "paused"]
    if a.json:
        print(
            json.dumps(
                [
                    {
                        "run_id": r["run_id"],
                        "severity": r["severity"],
                        "alert": r["alert"],
                        "service": r["service"],
                        "actions": (r["pending"] or {}).get("actions", []),
                    }
                    for r in rows
                ],
                indent=1,
            )
        )
        return 0
    if not rows:
        print("no runs awaiting approval")
    for r in rows:
        acts = ", ".join(x.get("action", "?") for x in (r["pending"] or {}).get("actions", []))
        print(f"{r['run_id']}  {r['severity']}  {r['alert']} on {r['service']}  ->  {acts}")
    return 0


def cmd_resume(a: argparse.Namespace) -> int:
    if a.approve == a.reject:
        print("pass exactly one of --approve / --reject", file=sys.stderr)
        return 2
    r = resume_run(
        a.run_id,
        "approve" if a.approve else "reject",
        note=a.note or "",
        by=a.by or "on-call (cli)",
        root=_root(a),
    )
    _print_result(r, a.json)
    return 0 if r.status in ("resolved", "escalated") else 1


def cmd_show(a: argparse.Namespace) -> int:
    from sherlog.engine.checkpoint import read_snapshot

    path = _root(a) / a.run_id
    if (
        not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}", a.run_id)
        or not (path / "state.json").exists()
    ):
        print(f"no run {a.run_id!r}", file=sys.stderr)
        return 1
    if a.postmortem:
        pm = path / "postmortem.md"
        print(pm.read_text() if pm.exists() else "no postmortem yet (run still open)")
        return 0
    view = summary(read_snapshot(path / "state.json"), path)
    if a.json:
        print(json.dumps(view, indent=1))
        return 0
    d = view["diagnosis"] or {}
    print(f"{view['run_id']}: {view['status']} {view['severity'] or ''}")
    print(f"  alert:     {view['alert']['name']} on {view['alert']['service']}")
    print(f"  cause:     {d.get('root_cause') or 'not established'}")
    for h in view["hypotheses"]:
        print(f"  {h['id']:4} {h['status']:9} {h['confidence']:.2f}  {h['statement'][:90]}")
    if view["awaiting_approval"]:
        print(f"  awaiting:  {json.dumps(view['awaiting_approval'])}")
    for x in view["actions_taken"]:
        print(f"  action:    {x}")
    if view["escalation_reason"]:
        print(f"  escalated: {view['escalation_reason']}")
    return 0


def cmd_trace(a: argparse.Namespace) -> int:
    from sherlog.web.render import trace_html

    path = _root(a) / a.run_id / "trace.jsonl"
    recs = read_trace(path)
    if not recs:
        print(f"no trace at {path}", file=sys.stderr)
        return 1
    out = Path(a.out) if a.out else path.with_suffix(".html")
    out.write_text(trace_html(recs, a.run_id))
    print(f"wrote {out}")
    print(json.dumps(totals(recs), indent=1))
    if a.open:
        webbrowser.open(out.resolve().as_uri())
    return 0


def cmd_eval(a: argparse.Namespace) -> int:
    from sherlog.evals.runner import run_eval

    s = run_eval(Path(a.cases), provider_name=a.provider, out_dir=Path(a.out), only=a.only)
    print(json.dumps(s, indent=1))
    if a.fail_under is not None and (s["pass_rate"] or 0) < a.fail_under:
        print(f"pass rate {s['pass_rate']} < {a.fail_under}", file=sys.stderr)
        return 1
    return 0


def cmd_graph(a: argparse.Namespace) -> int:
    from sherlog.workflow.build import build_spec

    spec = build_spec()
    spec.validate()
    print(spec.mermaid())
    return 0


def cmd_serve(a: argparse.Namespace) -> int:
    from sherlog.web.server import serve

    serve(port=a.port, provider=a.provider, host=a.host, cfg=_cfg(a))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sherlog", description="on-call incident copilot")
    p.add_argument("--config", help="sherlog.yaml (default: $SHERLOG_CONFIG or ./sherlog.yaml)")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate-data", help="generate the simulated scenarios")
    g.add_argument("--out")
    g.add_argument("--seed", type=int, default=42)
    g.add_argument("--only", nargs="*", help="scenario ids")
    g.set_defaults(fn=cmd_generate)
    n = sub.add_parser("init", help="write a starter sherlog.yaml")
    n.add_argument("--path", default="sherlog.yaml")
    n.add_argument("--force", action="store_true")
    n.set_defaults(fn=cmd_init)
    sub.add_parser("check", help="validate sherlog.yaml and test every data source").set_defaults(
        fn=cmd_check
    )
    c = sub.add_parser("record-change", help="record a deploy/config/flag change (for CI)")
    c.add_argument("--service", required=True)
    c.add_argument("--type", required=True, choices=["deploy", "config", "flag", "ops"])
    c.add_argument("--summary", required=True)
    c.add_argument("--from-version")
    c.add_argument("--to-version")
    c.add_argument("--author", default="ci")
    c.add_argument("--id")
    c.add_argument("--detail", action="append", help="key=value, repeatable")
    c.add_argument("--url", help="send to a running sherlog server instead of the local file")
    c.set_defaults(fn=cmd_record_change)
    i = sub.add_parser(
        "investigate",
        help="investigate an alert.json against your system (live) or a demo scenario",
    )
    i.add_argument("target", help="alert.json / Alertmanager payload, or a demo scenario name")
    i.add_argument("--at", help="live: investigate as of this ISO time instead of now")
    i.add_argument("--provider", choices=["offline", "anthropic"])
    i.add_argument("--auto-approve", action="store_true")
    i.add_argument("--json", action="store_true", help="machine-readable summary (for agents)")
    i.set_defaults(fn=cmd_investigate)
    pe = sub.add_parser("pending", help="list runs awaiting approval")
    pe.add_argument("--json", action="store_true")
    pe.set_defaults(fn=cmd_pending)
    sh = sub.add_parser("show", help="summarize a run (or print its postmortem)")
    sh.add_argument("run_id")
    sh.add_argument("--json", action="store_true")
    sh.add_argument("--postmortem", action="store_true")
    sh.set_defaults(fn=cmd_show)
    r = sub.add_parser("resume", help="approve or reject a paused run")
    r.add_argument("run_id")
    r.add_argument("--approve", action="store_true")
    r.add_argument("--reject", action="store_true")
    r.add_argument("--note")
    r.add_argument("--by")
    r.add_argument("--json", action="store_true")
    r.set_defaults(fn=cmd_resume)
    t = sub.add_parser("trace", help="render a run's trace as self-contained HTML")
    t.add_argument("run_id")
    t.add_argument("--out")
    t.add_argument("--open", action="store_true")
    t.set_defaults(fn=cmd_trace)
    e = sub.add_parser("eval", help="run the eval suite")
    e.add_argument("--cases", default="evals/cases.jsonl")
    e.add_argument("--provider", choices=["offline", "anthropic"])
    e.add_argument("--out", default="results")
    e.add_argument("--only", help="regex on case id")
    e.add_argument("--fail-under", type=float)
    e.set_defaults(fn=cmd_eval)
    sub.add_parser("graph", help="print the workflow as Mermaid").set_defaults(fn=cmd_graph)
    s = sub.add_parser("serve", help="dashboard + alert/change webhooks")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--host", default="127.0.0.1", help="non-loopback requires SHERLOG_TOKEN")
    s.add_argument("--provider", choices=["offline", "anthropic"])
    s.set_defaults(fn=cmd_serve)
    args = p.parse_args(argv)
    code: int = args.fn(args)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
