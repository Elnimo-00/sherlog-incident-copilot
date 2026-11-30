"""sherlog command line."""

from __future__ import annotations

import argparse
import json
import sys
import webbrowser
from pathlib import Path

from sherlog.engine.tracing import read_trace, totals
from sherlog.workflow.runner import data_dir, list_runs, resume_run, runs_dir, start_run


def _print_result(r: object) -> None:
    from sherlog.workflow.runner import RunResult

    assert isinstance(r, RunResult)
    s = r.state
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


def cmd_investigate(a: argparse.Namespace) -> int:
    r = start_run(a.target, provider=a.provider, auto_approve=a.auto_approve)
    _print_result(r)
    return 0 if r.status in ("resolved", "paused", "duplicate") else 1


def cmd_pending(a: argparse.Namespace) -> int:
    rows = [r for r in list_runs() if r["status"] == "paused"]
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
    )
    _print_result(r)
    return 0 if r.status in ("resolved", "escalated") else 1


def cmd_trace(a: argparse.Namespace) -> int:
    from sherlog.web.render import trace_html

    path = runs_dir() / a.run_id / "trace.jsonl"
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

    serve(port=a.port, provider=a.provider)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sherlog", description="on-call incident copilot")
    sub = p.add_subparsers(dest="cmd", required=True)
    g = sub.add_parser("generate-data", help="generate the simulated scenarios")
    g.add_argument("--out")
    g.add_argument("--seed", type=int, default=42)
    g.add_argument("--only", nargs="*", help="scenario ids")
    g.set_defaults(fn=cmd_generate)
    i = sub.add_parser("investigate", help="investigate a scenario (name/number) or alert.json")
    i.add_argument("target")
    i.add_argument("--provider", choices=["offline", "anthropic"])
    i.add_argument("--auto-approve", action="store_true")
    i.set_defaults(fn=cmd_investigate)
    sub.add_parser("pending", help="list runs awaiting approval").set_defaults(fn=cmd_pending)
    r = sub.add_parser("resume", help="approve or reject a paused run")
    r.add_argument("run_id")
    r.add_argument("--approve", action="store_true")
    r.add_argument("--reject", action="store_true")
    r.add_argument("--note")
    r.add_argument("--by")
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
    s = sub.add_parser("serve", help="local dashboard on 127.0.0.1")
    s.add_argument("--port", type=int, default=8765)
    s.add_argument("--provider", choices=["offline", "anthropic"])
    s.set_defaults(fn=cmd_serve)
    args = p.parse_args(argv)
    code: int = args.fn(args)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
