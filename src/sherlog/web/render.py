"""Self-contained HTML: the trace viewer and the dashboard pages. Every value that came from
data, logs or a model goes through `e()` (html.escape) -- log lines are attacker-controlled."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

from sherlog.engine.tracing import totals
from sherlog.timeutil import parse_ts

CSS = """
:root{--bg:#0f1115;--panel:#171a21;--line:#2a2f3a;--fg:#e6e8eb;--dim:#8b93a1;--ok:#3fb950;
--bad:#f85149;--warn:#d29922;--acc:#58a6ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);
font:14px/1.45 ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif}
a{color:var(--acc);text-decoration:none}a:hover{text-decoration:underline}
header{padding:14px 24px;border-bottom:1px solid var(--line);display:flex;gap:16px;align-items:center}
header b{font-size:16px}main{padding:20px 24px;max-width:1400px}
h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--dim);margin:22px 0 8px}
table{border-collapse:collapse;width:100%}td,th{padding:6px 8px;border-bottom:1px solid var(--line);
text-align:left;vertical-align:top}th{color:var(--dim);font-weight:500}
.panel{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
.pill{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px;border:1px solid var(--line)}
.resolved,.supported,.supports,.ok{color:var(--ok);border-color:var(--ok)}
.escalated,.rejected,.refutes,.bad{color:var(--bad);border-color:var(--bad)}
.paused,.open,.neutral{color:var(--warn);border-color:var(--warn)}
.dim{color:var(--dim)}code,.mono{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace}
.bar{height:6px;background:var(--line);border-radius:3px;overflow:hidden;margin-top:6px}
.bar>i{display:block;height:100%;background:var(--acc)}
.hyp.rejected{opacity:.55}.hyp h3{margin:0 0 4px;font-size:14px}
button{background:var(--acc);color:#000;border:0;border-radius:6px;padding:8px 14px;font-weight:600;
cursor:pointer}button.reject{background:var(--bad)}input,select{background:var(--bg);color:var(--fg);
border:1px solid var(--line);border-radius:6px;padding:7px}
details{border-left:2px solid var(--line);margin:2px 0 2px 10px;padding-left:8px}
summary{cursor:pointer}.k-llm{color:#d2a8ff}.k-tool{color:#79c0ff}.k-node{color:#e6e8eb}
.k-action{color:#ffa657}.k-run{color:var(--ok)}pre{white-space:pre-wrap;word-break:break-word;
background:var(--bg);padding:8px;border-radius:6px;max-height:420px;overflow:auto}
.md h1{font-size:18px}.md h2{color:var(--fg);text-transform:none;font-size:15px}
"""


def e(v: Any) -> str:
    return html.escape("" if v is None else str(v), quote=True)


def login_page(error: bool = False) -> str:
    msg = "<p class='bad'>wrong token</p>" if error else ""
    return page(
        "sherlog login",
        f"<h2>sign in</h2><form class='panel' method='post' action='/login'>{msg}"
        "<input type='password' name='token' placeholder='SHERLOG_TOKEN' size='40' autofocus> "
        "<button>sign in</button></form>",
    )


def page(title: str, body: str, nav: str = "") -> str:
    return (
        f"<!doctype html><html><head><meta charset='utf-8'>"
        f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
        f"<title>{e(title)}</title><style>{CSS}</style></head><body>"
        f"<header><b>sherlog</b><span class='dim'>on-call incident copilot</span>{nav}</header>"
        f"<main>{body}</main></body></html>"
    )


def pill(text: Any, cls: str | None = None) -> str:
    return f"<span class='pill {e(cls or text)}'>{e(text)}</span>"


# ------------------------------------------------------------------ trace viewer
def trace_html(records: list[dict[str, Any]], title: str) -> str:
    kids: dict[str | None, list[dict[str, Any]]] = {}
    for r in records:
        kids.setdefault(r["parent_id"], []).append(r)
    for v in kids.values():
        v.sort(key=lambda r: r["start_epoch"])
    ids = {r["span_id"] for r in records}
    roots = [r for r in records if r["parent_id"] not in ids]
    roots.sort(key=lambda r: r["start_epoch"])

    def label(r: dict[str, Any]) -> str:
        a = r["attrs"]
        extra = ""
        if r["kind"] == "llm":
            extra = (
                f" · {e(a.get('purpose'))} · {e(a.get('input_tokens'))}→{e(a.get('output_tokens'))} tok"
                f" · ${float(a.get('cost_usd', 0)):.4f}"
            )
        elif r["kind"] == "tool":
            extra = f" · {e(a.get('evidence_id', ''))}" + (" · cached" if a.get("cached") else "")
        err = " <span class='bad'>error</span>" if a.get("status") == "error" else ""
        return (
            f"<span class='k-{e(r['kind'])}'>{e(r['kind'])}</span> <b>{e(r['name'])}</b>"
            f"<span class='dim'>{extra} · {r['duration_ms']:.0f} ms</span>{err}"
        )

    def node(r: dict[str, Any], depth: int) -> str:
        attrs = json.dumps(r["attrs"], indent=1, default=str)
        inner = "".join(node(c, depth + 1) for c in kids.get(r["span_id"], []))
        opened = " open" if depth < 1 else ""
        return (
            f"<details{opened}><summary>{label(r)}</summary>"
            f"<details><summary class='dim'>attributes</summary><pre>{e(attrs)}</pre></details>"
            f"{inner}</details>"
        )

    t = totals(records)
    stats = " · ".join(f"{e(k)}: <b>{e(v)}</b>" for k, v in t.items())
    body = f"<h2>totals</h2><div class='panel'>{stats}</div><h2>spans</h2><div class='panel mono'>"
    body += "".join(node(r, 0) for r in roots) + "</div>"
    return page(f"trace {title}", body)


# ------------------------------------------------------------------ charts
def svg_chart(
    values: list[float],
    start: str,
    step: float,
    threshold: float | None,
    marks: list[tuple[str, str]],
    post: list[float] | None = None,
    w: int = 900,
    h: int = 200,
) -> str:
    allv = values + (post or [])
    if not allv:
        return ""
    lo, hi = (
        min(allv + ([threshold] if threshold is not None else [])),
        max(allv + ([threshold] if threshold is not None else [])),
    )
    hi = hi if hi > lo else lo + 1
    n = len(allv)
    t0 = parse_ts(start)

    def x(i: float) -> float:
        return 40 + (w - 50) * i / max(1, n - 1)

    def y(v: float) -> float:
        return 10 + (h - 30) * (1 - (v - lo) / (hi - lo))

    def path(vals: list[float], off: int) -> str:
        return " ".join(
            f"{'M' if i == 0 else 'L'}{x(i + off):.1f},{y(v):.1f}" for i, v in enumerate(vals)
        )

    out = [f"<svg viewBox='0 0 {w} {h}' width='100%' role='img'>"]
    out.append(
        f"<text x='2' y='14' fill='#8b93a1' font-size='10'>{hi:.3g}</text>"
        f"<text x='2' y='{h - 20}' fill='#8b93a1' font-size='10'>{lo:.3g}</text>"
    )
    if threshold is not None:
        out.append(
            f"<line x1='40' x2='{w - 10}' y1='{y(threshold):.1f}' y2='{y(threshold):.1f}' "
            f"stroke='#d29922' stroke-dasharray='4 3'/>"
        )
    last_x, row = -1e9, 0
    for ts, text in sorted(marks, key=lambda m: parse_ts(m[0])):
        i = (parse_ts(ts) - t0) / step
        if 0 <= i < n:
            row = row + 1 if x(i) - last_x < 60 else 0  # stagger labels that would overlap
            last_x = x(i)
            out.append(
                f"<line x1='{x(i):.1f}' x2='{x(i):.1f}' y1='10' y2='{h - 20}' stroke='#58a6ff' "
                f"stroke-opacity='.5'/><text x='{x(i) + 3:.1f}' y='{h - 6 - 12 * (row % 3)}' "
                f"fill='#58a6ff' "
                f"font-size='10'>{e(text)}</text>"
            )
    out.append(f"<path d='{path(values, 0)}' fill='none' stroke='#e6e8eb' stroke-width='1.3'/>")
    if post:
        out.append(
            f"<path d='{path(post, len(values))}' fill='none' stroke='#3fb950' stroke-width='1.3'/>"
        )
    out.append("</svg>")
    return "".join(out)


def alert_chart(state: dict[str, Any]) -> str:
    alert = state.get("alert")
    if not alert:
        return ""
    sdir = Path(state["scenario_dir"])
    m = json.loads((sdir / "metrics.json").read_text())
    vals = (m["series"].get(alert["service"]) or {}).get(alert["metric"])
    if not vals:
        return ""
    step = float(m["step"])
    keep = min(len(vals), int(7200 / step))  # up to two hours before the investigation
    start_epoch = parse_ts(m["start"]) + step * (len(vals) - keep)
    vals = vals[-keep:]
    from sherlog.timeutil import iso

    post = None
    if state.get("actions"):
        verified = sorted((sdir.parent / "verify").glob("post_metrics_*.json"))
        if verified:  # live run: what Prometheus showed after the fix
            pm = json.loads(verified[-1].read_text())
            post = (pm["series"].get(alert["service"]) or {}).get(alert["metric"])
        elif (sdir / "ground_truth.json").exists():  # demo run: the simulator's stream
            from sherlog.sim.simulator import Simulator

            sim = Simulator(sdir, [a["action"] for a in state["actions"]])
            post = sim.post_metrics()["series"][alert["service"]][alert["metric"]]
    marks = [(c["ts"], c["id"]) for c in (state.get("context") or {}).get("changes", [])]
    marks.append((alert["fired_at"], "alert"))
    return svg_chart(vals, iso(start_epoch), step, alert["threshold"], marks, post)


# ------------------------------------------------------------------ pages
def runs_page(
    rows: list[dict[str, Any]],
    scenarios: list[str],
    csrf: str,
    live: dict[str, Any] | None = None,
) -> str:
    if live:
        queued = ", ".join(e(x) for x in live.get("in_flight", [])) or "none"
        body = (
            f"<h2>connected</h2><div class='panel'><b>{e(live['platform'])}</b> · "
            f"{len(live['services'])} services ({e(', '.join(live['services']))})<br>"
            f"<span class='dim'>prometheus</span> {e(live['prometheus'])} · "
            f"<span class='dim'>loki</span> {e(live['loki'])} · "
            f"<span class='dim'>executor</span> {e(live['executor'])}<br>"
            f"<span class='dim'>alerts:</span> <code>POST /webhook/alertmanager</code> · "
            f"<code>POST /webhook/alert</code> · <span class='dim'>changes:</span> "
            f"<code>POST /webhook/change</code><br><span class='dim'>investigating now:</span> "
            f"{queued}</div>"
        )
    else:
        opts = "".join(f"<option value='{e(s)}'>{e(s)}</option>" for s in scenarios)
        body = (
            f"<h2>start an investigation</h2><form class='panel' method='post' action='/investigate'>"
            f"<input type='hidden' name='csrf' value='{e(csrf)}'><select name='scenario'>{opts}</select> "
            f"<label class='dim'><input type='checkbox' name='auto' value='1'> auto-approve</label> "
            f"<button>investigate</button> <span class='dim'>demo scenarios; runs offline unless "
            f"ANTHROPIC_API_KEY is set</span></form>"
        )
    body += (
        "<h2>runs</h2><table><tr><th>run</th><th>status</th><th>severity</th>"
        "<th>alert</th><th>service</th><th>scenario</th><th>updated</th></tr>"
    )
    for r in rows:
        body += (
            f"<tr><td><a href='/runs/{e(r['run_id'])}'>{e(r['run_id'])}</a></td>"
            f"<td>{pill(r['status'])}</td><td>{e(r['severity'])}</td><td>{e(r['alert'])}</td>"
            f"<td>{e(r['service'])}</td><td>{e(r['scenario'])}</td>"
            f"<td class='dim'>{e(str(r['updated'])[:19])}</td></tr>"
        )
    if not rows:
        body += "<tr><td colspan='7' class='dim'>no runs yet</td></tr>"
    body += "</table>"
    return page("sherlog runs", body)


def _md(text: str) -> str:
    """Tiny, escape-first markdown: headings, bullets, tables, bold, code."""
    import re

    out = []
    in_table = False
    for raw in text.splitlines():
        line = e(raw)
        line = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", line)
        line = re.sub(r"`(.+?)`", r"<code>\1</code>", line)
        line = re.sub(r"(?<!\w)_(.+?)_(?!\w)", r"<i>\1</i>", line)
        if raw.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(set(c) <= {"-"} for c in cells):
                continue
            if not in_table:
                out.append("<table>")
                in_table = True
            out.append("<tr>" + "".join(f"<td>{c}</td>" for c in cells) + "</tr>")
            continue
        if in_table:
            out.append("</table>")
            in_table = False
        if raw.startswith("### "):
            out.append(f"<h3>{line[4:]}</h3>")
        elif raw.startswith("## "):
            out.append(f"<h2>{line[3:]}</h2>")
        elif raw.startswith("# "):
            out.append(f"<h1>{line[2:]}</h1>")
        elif raw.startswith("- "):
            out.append(f"<div>• {line[2:]}</div>")
        elif raw.strip():
            out.append(f"<p>{line}</p>")
    if in_table:
        out.append("</table>")
    return "".join(out)


def _usage(u: Any) -> str:
    if not isinstance(u, dict):
        return e(u)
    return " · ".join(f"{e(k).replace('_', ' ')} <b>{e(v)}</b>" for k, v in u.items())


def run_page(s: dict[str, Any], csrf: str) -> str:
    rid = s["run_id"]
    a = s.get("alert") or {}
    d = s.get("diagnosis")
    top = (
        f"<div class='grid'><div class='panel'><div class='dim'>status</div>{pill(s.get('status'))}</div>"
        f"<div class='panel'><div class='dim'>severity</div><b>{e(s.get('severity'))}</b> "
        f"<span class='dim'>{e(s.get('severity_reason'))}</span></div>"
        f"<div class='panel'><div class='dim'>alert</div><b>{e(a.get('name'))}</b> on "
        f"<code>{e(a.get('service'))}</code><br><span class='dim'>{e(a.get('summary'))}</span></div>"
        f"<div class='panel'><div class='dim'>usage</div>{_usage(s.get('usage'))}<br>"
        f"<a href='/runs/{e(rid)}/trace'>open trace</a></div></div>"
    )
    body = f"<h2>run {e(rid)}</h2>{top}"
    pending = s.get("pending")
    if s.get("status") == "paused" and pending:
        acts = "".join(
            f"<li><code>{e(json.dumps(x))}</code></li>" for x in pending.get("actions", [])
        )
        body += (
            f"<h2>approval required</h2><div class='panel'><p>{e(pending.get('diagnosis'))}</p>"
            f"<ul>{acts}</ul><form method='post' action='/runs/{e(rid)}/decision'>"
            f"<input type='hidden' name='csrf' value='{e(csrf)}'>"
            f"<input name='note' placeholder='note (optional)' size='50'> "
            f"<button name='decision' value='approve'>approve</button> "
            f"<button class='reject' name='decision' value='reject'>reject</button></form></div>"
        )
    chart = alert_chart(s)
    if chart:
        body += (
            f"<h2>{e(a.get('service'))}.{e(a.get('metric'))} "
            f"<span class='dim'>(white: before · green: after actions · dashed: threshold)</span></h2>"
            f"<div class='panel'>{chart}</div>"
        )
    if d:
        body += (
            f"<h2>diagnosis</h2><div class='panel'><b>{e(d['root_cause'])}</b><br>"
            f"<span class='dim'>category</span> <code>{e(d['category'])}</code> "
            f"<span class='dim'>service</span> <code>{e(d['service'])}</code> "
            f"<span class='dim'>culprit</span> <code>{e(d.get('culprit_change_id'))}</code> "
            f"<span class='dim'>confidence</span> {float(d['confidence']):.2f} "
            f"<span class='dim'>evidence</span> {e(', '.join(d['cited_evidence']))}</div>"
        )
    body += "<h2>hypothesis board</h2><div class='grid'>"
    for h in s.get("hypotheses", []):
        hist = " → ".join(f"{x:.2f}" for x in h.get("confidence_history", []))
        body += (
            f"<div class='panel hyp {e(h['status'])}'><h3>{e(h['id'])} {pill(h['status'])}</h3>"
            f"<div>{e(h['statement'])}</div><div class='dim'>{e(h['category'])} · "
            f"{e(h['service'])} · {e(h.get('change_id'))}</div>"
            f"<div class='bar'><i style='width:{float(h['confidence']) * 100:.0f}%'></i></div>"
            f"<div class='dim mono'>{e(hist)}</div>"
            + (
                f"<div class='bad'>{e(h.get('rejection_reason'))}</div>"
                if h.get("rejection_reason")
                else ""
            )
            + "</div>"
        )
    body += "</div>"
    if s.get("security_notes"):
        body += (
            "<h2>security</h2><div class='panel'>"
            + "".join(f"<div class='bad'>{e(n)}</div>" for n in s["security_notes"])
            + "</div>"
        )
    body += "<h2>evidence</h2><table><tr><th>id</th><th>tool</th><th>excerpt</th><th>assessments</th></tr>"
    for ev in s.get("evidence", []):
        ass = " ".join(
            f"{pill(x['hypothesis_id'] + ' ' + x['verdict'], x['verdict'])}"
            for x in ev.get("assessments", [])
        )
        body += (
            f"<tr><td class='mono'>{e(ev['id'])}</td><td>{e(ev['tool'])}</td>"
            f"<td class='mono'>{e(ev['excerpt'][:300])}</td><td>{ass}</td></tr>"
        )
    body += "</table><h2>timeline</h2><table>"
    for ev in s.get("events", []):
        body += (
            f"<tr><td class='mono dim'>{e(ev['at'][11:19])}</td><td>{e(ev['node'])}</td>"
            f"<td>{e(ev['message'])}</td></tr>"
        )
    body += "</table>"
    if s.get("postmortem_md"):
        body += f"<h2>postmortem</h2><div class='panel md'>{_md(s['postmortem_md'])}</div>"
    if s.get("slack_update"):
        body += f"<h2>slack update</h2><pre>{e(s['slack_update'])}</pre>"
    nav = "<a href='/'>all runs</a>"
    return page(f"sherlog {rid}", body, nav)
