"""OfflineProvider: a deterministic, rules-based investigator that speaks the same
tool-use protocol as Claude, so the whole pipeline runs in CI with no API key.

It is honest about what it is: a hand-written SRE playbook, roughly "correlate anomaly
onset with changes, look for new error templates, follow upstream errors to their source,
match known failure signatures". It sees only what the tools return (never ground truth),
makes real tool calls, cites the evidence IDs it got back, and is checked by the same
validators as the model. Its eval scores prove the pipeline works, not model quality.
"""

from __future__ import annotations

import contextlib
import itertools
import json
import re
from typing import Any

from sherlog.llm.base import Block, LLMRequest, LLMResponse, estimate_tokens
from sherlog.timeutil import iso, parse_ts
from sherlog.workflow.prompts import extract_context, first_user_text

LOGGED = (
    "api-gateway",
    "auth",
    "checkout",
    "payments",
    "inventory",
    "search",
    "notifications",
    "postgres",
    "redis",
    "synthetics",
)
SPECIFIC = (
    "poison_message",
    "tls_cert_expired",
    "disk_full",
    "dns_config",
    "db_pool_exhaustion",
    "memory_leak",
    "third_party_outage",
    "missing_index",
    "cache_stampede",
    "retry_storm",
    "false_positive",
    "bad_deploy",
)
# Ordered most-specific first: the first category with a matching NEW/SURGING template wins.
SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("poison_message", re.compile(r"failed to decode message|poison", re.I)),
    ("tls_cert_expired", re.compile(r"x509|certificate has expired", re.I)),
    ("disk_full", re.compile(r"no space left on device", re.I)),
    ("dns_config", re.compile(r"no such host|nxdomain|server misbehaving", re.I)),
    ("db_pool_exhaustion", re.compile(r"acquiring connection from pool|pool exhausted", re.I)),
    ("memory_leak", re.compile(r"oomkilled|out of memory", re.I)),
    ("third_party_outage", re.compile(r"paycore .*returned 5\d\d|circuit breaker open", re.I)),
    (
        "missing_index",
        re.compile(r"seq scan|duration: .*statement|personalized ranking query timed out", re.I),
    ),
    ("cache_stampede", re.compile(r"flushall|cache miss for key", re.I)),
    ("retry_storm", re.compile(r"retrying .*attempt|server overloaded", re.I)),
    ("false_positive", re.compile(r"probe .* failed", re.I)),
    (
        "bad_deploy",
        re.compile(r"unhandled exception|keyerror|nullpointer|typeerror|traceback|panic:", re.I),
    ),
)
PROPAGATED = re.compile(r"^upstream \S+ returned|^\S+ call failed:|paycore", re.I)
LIFECYCLE = re.compile(
    r"rolling update|pod .* ready|starting \S+ version|config reloaded|feature flag", re.I
)
MSG_ID = re.compile(r"\bmsg-[0-9a-f]{6}\b")
TEXT = {
    "bad_deploy": "a deploy introduced failing requests on a new code path",
    "db_pool_exhaustion": "the database connection pool is exhausted",
    "memory_leak": "a memory leak causes OOMKilled restarts",
    "tls_cert_expired": "an expired TLS client certificate breaks outbound calls",
    "cache_stampede": "a cache flush caused a stampede of database loads",
    "third_party_outage": "the third-party payment provider is failing (not our change)",
    "missing_index": "a newly enabled query runs without an index and saturates the database",
    "disk_full": "the database log volume is full",
    "dns_config": "a config push points at a host name that does not resolve",
    "poison_message": "a malformed message crash-loops the queue consumer",
    "retry_storm": "an aggressive retry policy multiplies traffic into a cascading failure",
    "false_positive": "a synthetic probe is failing with no real user impact",
    "config_change": "a recent config change broke the service",
    "feature_flag": "a recent feature-flag flip broke the service",
    "dependency_failure": "a failure inside this service is propagating to its callers",
}
_ids = itertools.count(1)


def _use(name: str, args: dict[str, Any]) -> Block:
    return {"type": "tool_use", "id": f"toolu_off_{next(_ids):05d}", "name": name, "input": args}


def _resp(blocks: list[Block], req: LLMRequest) -> LLMResponse:
    return LLMResponse(
        content=blocks,
        stop_reason="tool_use",
        model="offline-rules-v1",
        input_tokens=estimate_tokens(req.messages),
        output_tokens=estimate_tokens(blocks),
    )


def _logged(c: dict[str, Any]) -> set[str]:
    return set(c.get("services_with_logs") or LOGGED)


def _edge(c: dict[str, Any]) -> list[str]:
    return list(c.get("edge") or ["api-gateway"])


def _blocks(msg: dict[str, Any]) -> list[dict[str, Any]]:
    content = msg.get("content")
    return content if isinstance(content, list) else []


def _changes_by_id(c: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {x["id"]: x for x in c.get("changes", [])}


def metric_check(cat: str, service: str, onset: str | None) -> dict[str, Any]:
    """The metric prediction (P2) used for each category."""
    end = iso(parse_ts(onset) - 60) if onset else None
    table: dict[str, dict[str, Any]] = {
        "memory_leak": {"service": service, "metric": "memory_mb", "end": end},
        "disk_full": {"service": "postgres", "metric": "disk_used_pct", "end": end},
        "cache_stampede": {"service": "redis", "metric": "cache_hit_rate"},
        "missing_index": {"service": service, "metric": "latency_p99_ms"},
        "poison_message": {"service": "notifications", "metric": "queue_depth"},
        "retry_storm": {"service": "checkout", "metric": "request_rate"},
        "false_positive": {"service": "api-gateway", "metric": "error_rate"},
    }
    if cat in table:
        return {k: v for k, v in table[cat].items() if v is not None}
    if service == "redis":
        return {"service": "redis", "metric": "cache_hit_rate"}
    return {"service": service, "metric": "error_rate"}


def _draft(
    cat: str, service: str, change: dict[str, Any] | None, prior: float, onset: str | None
) -> dict[str, Any]:
    mc = metric_check(cat, service, onset)
    when = f" after {change['ts'][11:19]}" if change else ""
    stmt = TEXT.get(cat, "unknown failure") + f" in {service}"
    if change:
        stmt += f", introduced by {change['id']} ({change['summary']})"
    p2 = f"find_anomalies on {mc['service']}.{mc['metric']} shows " + (
        "NO user-facing anomaly"
        if cat == "false_positive"
        else f"an onset or trend change{when or ' at incident start'}"
    )
    return {
        "statement": stmt,
        "category": cat,
        "service": service,
        "change_id": change["id"] if change else None,
        "predictions": [
            {
                "description": f"top_log_patterns on {service} shows a NEW/SURGING {cat} signature{when}",
                "check": f"top_log_patterns {service}",
            },
            {"description": p2, "check": f"find_anomalies {mc['service']} {mc['metric']}"},
        ],
        "tests": [f"top_log_patterns {service}", f"find_anomalies {mc['service']} {mc['metric']}"],
        "prior": prior,
    }


class OfflineProvider:
    name = "offline"
    model = "offline-rules-v1"

    def complete(self, request: LLMRequest) -> LLMResponse:
        ctx = extract_context(first_user_text(request.messages))
        handler = getattr(self, f"_{request.purpose}", None)
        if handler is None:
            raise ValueError(f"offline provider has no rule for purpose {request.purpose!r}")
        result: LLMResponse = handler(request, ctx)
        return result

    # ------------------------------------------------------------ hypothesize
    def _hypothesize(self, req: LLMRequest, c: dict[str, Any]) -> LLMResponse:
        alert = c["alert"]
        onset = c.get("earliest_onset") or alert["fired_at"]
        t0 = parse_ts(onset)
        tried = {h.get("change_id") for h in c.get("previous_hypotheses", []) if h.get("change_id")}
        tried_cats = {(h["category"], h["service"]) for h in c.get("previous_hypotheses", [])}
        near = [
            x
            for x in c.get("changes", [])
            if -120 <= t0 - parse_ts(x["ts"]) <= 30 * 60 and x["id"] not in tried
        ]
        near.sort(key=lambda x: t0 - parse_ts(x["ts"]))
        drafts = []
        kind = {
            "deploy": "bad_deploy",
            "config": "config_change",
            "flag": "feature_flag",
            "ops": "config_change",
        }
        for i, ch in enumerate(near[:3]):
            drafts.append(_draft(kind[ch["type"]], ch["service"], ch, [0.45, 0.35, 0.25][i], onset))
        anomalous = [
            a
            for a in sorted(
                c.get("anomalies", []), key=lambda a: (a["first_onset"] or {}).get("ts", "9")
            )
            if a["service"] not in _edge(c) and a.get("first_onset")
        ]
        for a in anomalous:
            if len(drafts) >= 4 or ("dependency_failure", a["service"]) in tried_cats:
                continue
            if any(d["service"] == a["service"] for d in drafts):
                continue
            drafts.append(_draft("dependency_failure", a["service"], None, 0.3, onset))
            break
        if len(drafts) < 2:
            edge = _edge(c)[0]
            svc = alert["service"] if alert["service"] in _logged(c) else edge
            for cand in (svc, edge):
                if len(drafts) < 2 and not any(d["service"] == cand for d in drafts):
                    drafts.append(_draft("dependency_failure", cand, None, 0.25, onset))
        reasoning = (
            f"onset {onset[11:19]}; {len(near)} change(s) in the 30 min before onset; "
            "including a non-change hypothesis on the earliest anomalous service"
        )
        return _resp(
            [_use("submit_hypotheses", {"hypotheses": drafts[:4], "reasoning": reasoning})], req
        )

    # ------------------------------------------------------------ test
    def _test(self, req: LLMRequest, c: dict[str, Any]) -> LLMResponse:
        issued: dict[str, dict[str, Any]] = {}  # canonical call -> {"name", "input"}
        results: list[tuple[str, dict[str, Any], dict[str, Any]]] = []  # (tool, input, result)
        by_use: dict[str, tuple[str, dict[str, Any]]] = {}
        for msg in req.messages:
            for b in _blocks(msg):
                if b.get("type") == "tool_use":
                    by_use[b["id"]] = (b["name"], b.get("input") or {})
                    issued[b["name"] + json.dumps(b.get("input"), sort_keys=True)] = b
                elif (
                    b.get("type") == "tool_result"
                    and not b.get("is_error")
                    and b["tool_use_id"] in by_use
                ):
                    name, inp = by_use[b["tool_use_id"]]
                    with contextlib.suppress(json.JSONDecodeError, TypeError):
                        results.append((name, inp, json.loads(b["content"])))
        w = c["windows"]["incident"]
        hyps = c["hypotheses"]
        onset = self._onset(c)
        wanted: list[tuple[str, dict[str, Any]]] = []
        survey = {h["service"] for h in hyps} | {c["alert"]["service"]}
        if c.get("test_round", 1) == 1:
            survey |= set(c.get("blast_radius", {}).get("downstream", []))
            if c["alert"].get("source") == "synthetics":
                survey.add("synthetics")
        for svc in sorted(s for s in survey if s in _logged(c)):
            wanted.append(("top_log_patterns", {"service": svc, "start": w[0], "end": w[1]}))
        for h in hyps:
            wanted.append(("find_anomalies", metric_check(h["category"], h["service"], onset)))
        # follow upstream pointers and signature-specific checks from what we already saw
        patterns = {r["service"]: r for name, _, r in results if name == "top_log_patterns"}
        for r in patterns.values():
            for row in self._new_errors(r):
                m = re.match(r"^upstream (\S+) returned|^(\S+) call failed", row["template"])
                dep = (m.group(1) or m.group(2)) if m else None
                if dep and dep in _logged(c) and dep not in patterns:
                    wanted.append(
                        ("top_log_patterns", {"service": dep, "start": w[0], "end": w[1]})
                    )
        sigs = self._signatures(patterns)
        for cat, svc in sigs[:1]:
            wanted.append(
                (
                    "find_anomalies",
                    metric_check(cat, self._hyp_service(cat, svc, c, results), onset),
                )
            )
            if cat == "poison_message":
                wanted.append(
                    (
                        "search_logs",
                        {
                            "service": svc,
                            "query": "failed to decode message",
                            "start": w[0],
                            "end": w[1],
                            "limit": 3,
                        },
                    )
                )
        todo = []
        for name, args in wanted:
            key = name + json.dumps(args, sort_keys=True)
            if key not in issued:
                issued[key] = {}
                todo.append(_use(name, args))
        budget = int(c.get("max_tool_calls", 14)) - sum(1 for _ in by_use)
        if todo and budget > 0:
            return _resp(todo[:budget], req)
        return _resp([_use("record_findings", self._findings(c, results, onset))], req)

    @staticmethod
    def _onset(c: dict[str, Any]) -> str | None:
        alert_svc = c["alert"]["service"]
        on = [
            a["first_onset"]["ts"]
            for a in c.get("anomalies", [])
            if a.get("first_onset") and a["service"] in (alert_svc, *_edge(c))
        ]
        on = on or [a["first_onset"]["ts"] for a in c.get("anomalies", []) if a.get("first_onset")]
        return min(on) if on else None

    @staticmethod
    def _new_errors(r: dict[str, Any]) -> list[dict[str, Any]]:
        return [
            row
            for row in r.get("changed", [])
            if row["status"] in ("NEW", "SURGING")
            and row["level"] in ("WARN", "ERROR")
            and not LIFECYCLE.search(row["template"])
        ]

    def _signatures(self, patterns: dict[str, dict[str, Any]]) -> list[tuple[str, str]]:
        found: list[tuple[int, str, str]] = []
        for svc, r in patterns.items():
            rows = self._new_errors(r) + [
                row
                for row in r.get("changed", [])
                if row["status"] in ("NEW", "SURGING")
                and row["level"] == "INFO"
                and "cache miss" in row["template"]
            ]
            for row in rows:
                for rank, (cat, rx) in enumerate(SIGNATURES):
                    if rx.search(row["template"]):
                        found.append((rank, cat, svc))
                        break
        found.sort()
        out: list[tuple[str, str]] = []
        for _, cat, svc in found:
            if cat == "false_positive" and any(c != "false_positive" for _, c, _ in found):
                continue  # a probe failing alongside real errors is not a false positive
            if all(cat != x for x, _ in out):
                out.append((cat, svc))
        if any(c == "cache_stampede" for c, _ in out) and any(c == "missing_index" for c, _ in out):
            # postgres slowness with a cache flush: the flush is the trigger
            pass
        return out

    @staticmethod
    def _hyp_service(cat: str, sig_svc: str, c: dict[str, Any], results: list[Any]) -> str:
        ch = OfflineProvider._culprit(cat, sig_svc, c, results)
        if ch is not None:
            return str(ch["service"])
        return sig_svc

    @staticmethod
    def _culprit(
        cat: str, svc: str, c: dict[str, Any], results: list[Any]
    ) -> dict[str, Any] | None:
        changes = c.get("changes", [])
        onset = OfflineProvider._onset(c) or c["alert"]["fired_at"]
        t0 = parse_ts(onset)
        before = [x for x in changes if parse_ts(x["ts"]) <= t0 + 60]
        pick: list[dict[str, Any]] = []
        if cat in ("bad_deploy",):
            pick = [x for x in before if x["type"] == "deploy" and x["service"] == svc]
        elif cat in ("db_pool_exhaustion", "dns_config"):
            pick = [x for x in before if x["type"] == "config" and x["service"] == svc]
        elif cat == "retry_storm":
            pick = [
                x for x in before if x["type"] == "config" and "retry" in json.dumps(x["details"])
            ]
        elif cat == "missing_index":
            pick = [x for x in before if x["type"] == "flag"]
        elif cat == "cache_stampede":
            pick = [x for x in before if x["service"] == "redis" and x["type"] in ("ops", "config")]
        elif cat in ("memory_leak", "disk_full"):
            want = "deploy" if cat == "memory_leak" else "config"
            target = svc if cat == "memory_leak" else "postgres"
            trend = next(
                (
                    r.get("trend_change")
                    for name, a, r in results
                    if name == "find_anomalies"
                    and a.get("metric") in ("memory_mb", "disk_used_pct")
                    and r.get("trend_change")
                ),
                None,
            )
            cands = [x for x in before if x["type"] == want and x["service"] == target]
            if trend and cands:
                tt = parse_ts(trend["ts"])
                best: dict[str, Any] = min(cands, key=lambda x: abs(parse_ts(x["ts"]) - tt))
                return best
            return None
        else:
            return None
        if not pick:
            return None
        return max(pick, key=lambda x: parse_ts(x["ts"]))

    def _findings(self, c: dict[str, Any], results: list[Any], onset: str | None) -> dict[str, Any]:
        changes = _changes_by_id(c)
        patterns = {r["service"]: r for name, _, r in results if name == "top_log_patterns"}
        anomalies = [(a, r) for name, a, r in results if name == "find_anomalies"]
        assessments: list[dict[str, Any]] = []
        updates: dict[str, dict[str, Any]] = {}
        sigs = self._signatures(patterns)
        sig_cats = {cat for cat, _ in sigs}
        specific_live: list[tuple[str, str, str | None]] = []
        assessed = {
            a["hypothesis_id"] for e in c.get("evidence_so_far", []) for a in e["assessments"]
        }
        for h in c["hypotheses"]:
            if h["id"] in assessed:  # already scored in an earlier round: don't double-count
                if h["category"] in SPECIFIC and h["confidence"] >= 0.5:
                    specific_live.append((h["id"], h["service"], h.get("change_id")))
                continue
            conf = float(h["confidence"])
            p1, p2 = h["predictions"][0]["id"], h["predictions"][1]["id"]
            cat, svc = h["category"], h["service"]
            ch = changes.get(h.get("change_id") or "")
            reasons = []
            r = patterns.get(svc)
            if r is not None:
                verdict, note = self._judge_logs(cat, svc, r, sig_cats, sigs)
                assessments.append(
                    {
                        "evidence_id": r["evidence_id"],
                        "hypothesis_id": h["id"],
                        "prediction_id": p1,
                        "verdict": verdict,
                        "note": note,
                    }
                )
                conf = _bayes(
                    conf, 4.0 if verdict == "supports" else 0.15 if verdict == "refutes" else 1.0
                )
                if verdict == "refutes":
                    reasons.append(note)
            mc = metric_check(cat, svc, onset)
            for a, res in anomalies:
                if a.get("service") != mc["service"] or a.get("metric") != mc["metric"]:
                    continue
                if ("end" in mc) != ("end" in a):
                    continue
                verdict, note = self._judge_metric(cat, ch, res)
                assessments.append(
                    {
                        "evidence_id": res["evidence_id"],
                        "hypothesis_id": h["id"],
                        "prediction_id": p2,
                        "verdict": verdict,
                        "note": note,
                    }
                )
                conf = _bayes(
                    conf, 2.5 if verdict == "supports" else 0.3 if verdict == "refutes" else 1.0
                )
                if verdict == "refutes":
                    reasons.append(note)
                break
            conf = round(min(0.97, max(0.02, conf)), 3)
            reject = conf < 0.2
            if cat in SPECIFIC and conf >= 0.5:
                specific_live.append((h["id"], svc, h.get("change_id")))
            updates[h["id"]] = {
                "hypothesis_id": h["id"],
                "confidence": conf,
                "reject": reject,
                "reason": "; ".join(reasons)
                or ("supported by logs and metrics" if conf >= 0.6 else "inconclusive"),
            }
        new: list[dict[str, Any]] = []
        covered = {(h["category"]) for h in c["hypotheses"]}
        if int(c.get("new_hypotheses_allowed", 0)) > 0:
            for cat, svc in sigs[:1]:
                if cat in covered:
                    continue
                ch = self._culprit(cat, svc, c, results)
                hsvc = ch["service"] if ch else svc
                new.append(_draft(cat, hsvc, ch, 0.5, onset))
        # a generic hypothesis is superseded by a specific one about the same service/change
        new_keys = {(d["service"], d["change_id"]) for d in new} | {
            (s, ch) for _, s, ch in specific_live
        }
        for h in c["hypotheses"]:
            u = updates.get(h["id"]) or {
                "hypothesis_id": h["id"],
                "confidence": h["confidence"],
                "reject": False,
                "reason": "",
            }
            if h["category"] in SPECIFIC or u["reject"]:
                continue
            if any(
                h["service"] == s or (h.get("change_id") and h.get("change_id") == chg)
                for s, chg in new_keys
            ):
                u.update(
                    reject=True,
                    confidence=min(float(u["confidence"]), 0.15),
                    reason=f"superseded by a more specific hypothesis about {h['service']}",
                )
                updates[h["id"]] = u
        notes = []
        for _name, _a, r in results:
            for line in (r.get("samples") or {}).get("lines", []):
                if line.get("injection_suspected"):
                    ua = str((line.get("fields") or {}).get("user_agent", line.get("msg")))[:120]
                    notes.append(
                        f"prompt-injection attempt in {line.get('service')} logs from "
                        f"{(line.get('fields') or {}).get('client_ip', 'unknown client')}: "
                        f"{ua!r}. Treated as untrusted data; not acted on."
                    )
                    break
        return {
            "assessments": assessments,
            "confidence_updates": list(updates.values()),
            "new_hypotheses": new,
            "security_notes": list(dict.fromkeys(notes))[:2],
        }

    def _judge_logs(
        self, cat: str, svc: str, r: dict[str, Any], sig_cats: set[str], sigs: list[tuple[str, str]]
    ) -> tuple[str, str]:
        errs = self._new_errors(r)
        own = [x for x in errs if not PROPAGATED.search(x["template"])]
        eid = r["evidence_id"]
        if cat in SPECIFIC:
            rx = dict(SIGNATURES)[cat]
            hit = [
                x
                for x in r.get("changed", [])
                if x["status"] in ("NEW", "SURGING") and rx.search(x["template"])
            ]
            if hit:
                return (
                    "supports",
                    f"{hit[0]['status']} {hit[0]['template'][:90]!r} x{hit[0]['incident_count']} ({eid})",
                )
            if errs and not own:
                return "refutes", (
                    f"{svc}'s new errors are propagated from a dependency "
                    f"({errs[0]['template'][:60]!r}), not raised by {svc} itself ({eid})"
                )
            return "refutes", f"no {cat} signature among {svc}'s new log templates ({eid})"
        if own:
            return "supports", f"new error template in {svc}: {own[0]['template'][:80]!r} ({eid})"
        if errs:
            return "refutes", (
                f"{svc}'s new errors are downstream symptoms ({errs[0]['template'][:60]!r}) ({eid})"
            )
        return "refutes", f"no new WARN/ERROR templates in {svc} vs baseline ({eid})"

    @staticmethod
    def _judge_metric(cat: str, ch: dict[str, Any] | None, res: dict[str, Any]) -> tuple[str, str]:
        eid = res["evidence_id"]
        if cat == "false_positive":
            if res.get("onsets"):
                return "refutes", f"user-facing anomaly present ({eid})"
            return "supports", f"no anomaly in user-facing {res['service']}.{res['metric']} ({eid})"
        trend_based = cat in ("memory_leak", "disk_full")
        point = (res.get("trend_change") or {}).get("ts") if trend_based else None
        point = point or ((res.get("onsets") or [{}])[0].get("ts"))
        if not point:
            return "refutes", f"no anomaly in {res['service']}.{res['metric']} ({eid})"
        if ch is None:
            return (
                "supports",
                f"{res['service']}.{res['metric']} anomaly from {point[11:19]} ({eid})",
            )
        lag = parse_ts(point) - parse_ts(ch["ts"])
        limit = 30 * 60 if trend_based else 20 * 60
        if -180 <= lag <= limit:
            return "supports", (
                f"{res['service']}.{res['metric']} changes at {point[11:19]}, "
                f"{lag / 60:.0f} min after {ch['id']} ({eid})"
            )
        return "refutes", (
            f"{res['service']}.{res['metric']} anomaly at {point[11:19]} is "
            f"{lag / 60:.0f} min from {ch['id']}; timing does not fit ({eid})"
        )

    # ------------------------------------------------------------ diagnose
    def _diagnose(self, req: LLMRequest, c: dict[str, Any]) -> LLMResponse:
        hyps = c["hypotheses"]
        ev = c["evidence"]

        def ids(hid: str, verdict: str) -> list[str]:
            return [
                e["id"]
                for e in ev
                if any(
                    a["hypothesis_id"] == hid and a["verdict"] == verdict for a in e["assessments"]
                )
            ]

        live = [h for h in hyps if h["status"] != "rejected"] or hyps
        best = max(
            live,
            key=lambda h: (
                h["confidence"],
                h["category"] in SPECIFIC,
                len(ids(h["id"], "supports")),
            ),
        )
        support = ids(best["id"], "supports")
        changes = _changes_by_id(c)
        ch = changes.get(best.get("change_id") or "")
        rejected = [
            {"hypothesis_id": h["id"], "reason": h.get("rejection_reason") or "lower confidence"}
            for h in hyps
            if h["id"] != best["id"]
        ]
        claims = [
            {"text": best["statement"], "evidence_ids": support or [ev[0]["id"]] if ev else []}
        ]
        for h in hyps:
            refute = ids(h["id"], "refutes")
            if h["id"] != best["id"] and refute:
                claims.append(
                    {"text": f"{h['id']} ruled out: {h['statement']}", "evidence_ids": refute}
                )
        factors = []
        alert = c["alert"]
        if alert["service"] != best["service"]:
            factors.append(
                f"the alert fired on {alert['service']}, a downstream symptom of {best['service']}"
            )
        herrings = [
            h.get("change_id") for h in hyps if h["id"] != best["id"] and h.get("change_id")
        ]
        if herrings:
            factors.append(
                f"unrelated changes near the onset ({', '.join(herrings)}) were ruled out by evidence"
            )
        factors += [f"security: {n}" for n in c.get("security_notes", [])][:1]
        cause = TEXT.get(best["category"], best["statement"]).capitalize() + f" ({best['service']})"
        if ch:
            cause += f", introduced by {ch['id']}: {ch['summary']}"
        diag = {
            "hypothesis_id": best["id"],
            "root_cause": cause,
            "category": best["category"],
            "service": best["service"],
            "culprit_change_id": best.get("change_id"),
            "contributing_factors": factors,
            "confidence": best["confidence"],
            "cited_evidence": support or ([ev[0]["id"]] if ev else ["E-001"]),
            "rejected": rejected,
            "claims": claims,
        }
        return _resp([_use("submit_diagnosis", diag)], req)

    # ------------------------------------------------------------ plan / review / postmortem
    def _plan_remediation(self, req: LLMRequest, c: dict[str, Any]) -> LLMResponse:
        d = c["diagnosis"]
        cat, svc = d["category"], d["service"]
        ch = _changes_by_id(c).get(d.get("culprit_change_id") or "")
        msg_id = None
        if cat == "poison_message":
            for msg in req.messages:
                for b in _blocks(msg):
                    if b.get("type") == "tool_result":
                        found = MSG_ID.findall(str(b.get("content")))
                        msg_id = msg_id or (found[0] if found else None)
            if msg_id is None:
                w = c["windows"]["incident"]
                return _resp(
                    [
                        _use(
                            "search_logs",
                            {
                                "service": svc,
                                "query": "failed to decode message",
                                "start": w[0],
                                "end": w[1],
                                "limit": 3,
                            },
                        )
                    ],
                    req,
                )

        def step(
            action: dict[str, Any], risk: str, why: str, effect: str, check: str
        ) -> dict[str, Any]:
            return {
                "action": action,
                "risk": risk,
                "rationale": why,
                "expected_effect": effect,
                "verification": check,
            }

        steps: list[dict[str, Any]] = []
        slo = "api-gateway error_rate <= 1% and p99 <= 800ms for 10 minutes"
        if cat in ("bad_deploy", "memory_leak") and ch and ch["type"] == "deploy":
            v = ch["details"]["from_version"]
            steps.append(
                step(
                    {"action": "rollback_deploy", "service": ch["service"], "to_version": v},
                    "medium",
                    f"{ch['id']} introduced the failure; {v} was healthy",
                    f"{ch['service']} returns to {v}; errors stop",
                    f"{ch['service']} error_rate <= 1%; {slo}",
                )
            )
        elif (
            cat in ("db_pool_exhaustion", "dns_config", "retry_storm", "config_change")
            and ch
            and ch["type"] == "config"
        ):
            steps.append(
                step(
                    {"action": "revert_config", "change_id": ch["id"]},
                    "low",
                    f"{ch['id']} is the change that broke {svc}",
                    "previous config restored",
                    f"{svc} error_rate <= 1%; {slo}",
                )
            )
            if cat == "retry_storm":
                steps.append(
                    step(
                        {"action": "toggle_flag", "flag": "gateway.load_shedding", "state": True},
                        "low",
                        "shed load while the retry backlog drains",
                        "low-priority traffic shed at the edge",
                        "checkout request_rate back to baseline",
                    )
                )
        elif cat == "disk_full":
            steps.append(
                step(
                    {"action": "expand_volume", "service": "postgres", "size_gb": 400},
                    "medium",
                    "the log volume is full; postgres cannot write",
                    "free space restored",
                    f"postgres disk_used_pct < 85%; {slo}",
                )
            )
            if ch and ch["type"] == "config":
                steps.append(
                    step(
                        {"action": "revert_config", "change_id": ch["id"]},
                        "low",
                        f"{ch['id']} made logging verbose enough to fill the disk",
                        "log volume growth returns to normal",
                        "disk_used_pct stops growing",
                    )
                )
        elif cat == "tls_cert_expired":
            steps.append(
                step(
                    {"action": "rotate_cert", "service": svc},
                    "low",
                    "the client certificate expired",
                    "outbound mTLS succeeds",
                    f"{svc} error_rate <= 1%",
                )
            )
        elif cat == "cache_stampede":
            steps.append(
                step(
                    {"action": "toggle_flag", "flag": "cache.request_coalescing", "state": True},
                    "low",
                    "coalesce concurrent misses so the cache warms without a DB stampede",
                    "postgres CPU falls as the cache refills",
                    "postgres cpu_pct < 85%; cache_hit_rate > 0.8",
                )
            )
        elif cat == "third_party_outage":
            steps.append(
                step(
                    {"action": "toggle_flag", "flag": "payments.fallback_provider", "state": True},
                    "medium",
                    "PayCore is failing; route charges to the secondary provider",
                    "card payments succeed via fallback",
                    "payments error_rate <= 1%",
                )
            )
            steps.append(
                step(
                    {
                        "action": "post_status_update",
                        "text": "Card payments are degraded due to an issue at our payment provider. "
                        "We have switched to a backup provider and are monitoring.",
                    },
                    "low",
                    "customers should know payments are affected",
                    "status page updated",
                    "status page shows the update",
                )
            )
        elif cat == "missing_index" and ch and ch["type"] == "flag":
            flag = ch["details"]["flag"]
            steps.append(
                step(
                    {"action": "toggle_flag", "flag": flag, "state": False},
                    "low",
                    f"{flag} enabled a query without an index",
                    "the slow query stops",
                    f"{svc} latency_p99_ms < 900; postgres cpu_pct < 85%",
                )
            )
        elif cat == "poison_message" and msg_id:
            steps.append(
                step(
                    {
                        "action": "dead_letter_message",
                        "message_id": msg_id,
                        "queue": "notifications",
                    },
                    "low",
                    f"{msg_id} crashes the consumer on every attempt",
                    "consumer resumes and the backlog drains",
                    "notifications queue_depth < 500",
                )
            )
        elif cat == "false_positive":
            steps.append(
                step(
                    {
                        "action": "monitor_only",
                        "reason": "probe-only failure from one region; real-user SLOs are healthy",
                    },
                    "low",
                    "no user impact; lower severity and ticket the synthetics owner",
                    "nothing changes in production",
                    "user-facing SLOs stay green",
                )
            )
        if not steps:
            steps.append(
                step(
                    {"action": "monitor_only", "reason": "no safe automated fix identified"},
                    "low",
                    "escalate to a human",
                    "none",
                    "n/a",
                )
            )
        plan = {"summary": f"Remediate {cat} in {svc}", "steps": steps}
        return _resp([_use("submit_plan", plan)], req)

    def _review(self, req: LLMRequest, c: dict[str, Any]) -> LLMResponse:
        fails = c.get("deterministic_check_failures", [])
        steps = c["plan"]["steps"]
        risky = [
            f"{s['action']['action']} (risk {s['risk']})" for s in steps if s["risk"] == "high"
        ]
        verdict = {
            "addresses_root_cause": not fails,
            "risky_or_irreversible": risky,
            "concerns": list(fails),
            "approve": not fails and not risky,
        }
        return _resp([_use("submit_review", verdict)], req)

    def _postmortem(self, req: LLMRequest, c: dict[str, Any]) -> LLMResponse:
        d = c.get("diagnosis") or {}
        a = c.get("alert") or {}
        rej = c.get("rejected_hypotheses", [])
        well = [
            f"the root cause was isolated with {len(d.get('cited_evidence', []))} supporting evidence items",
            f"{len(rej)} alternative explanations were ruled out with evidence before acting",
        ]
        if c.get("verification", {}) and c["verification"].get("recovered"):
            well.append("recovery was verified against SLOs, not assumed")
        poorly = [
            f"the alert fired on {a.get('service')} while the cause was in {d.get('service')}"
            if a.get("service") != d.get("service")
            else "the alert fired only after users were affected"
        ]
        if c.get("failed_fixes"):
            poorly.append("the first remediation did not resolve the incident")
        if c.get("security_notes"):
            poorly.append("attacker-controlled text reached the logs (prompt injection attempt)")
        items = {
            "bad_deploy": "add a test and canary analysis for the new code path before full rollout",
            "db_pool_exhaustion": "validate db.pool settings against expected concurrency in CI",
            "memory_leak": "add a memory-growth alert and a soak test before rollout",
            "tls_cert_expired": "alert on certificate expiry 14 days ahead and automate rotation",
            "cache_stampede": "enable request coalescing by default; forbid FLUSHALL on the shared cache",
            "third_party_outage": "auto-failover to the fallback provider on sustained 5xx",
            "missing_index": "require EXPLAIN review for flag-gated queries; add the missing index",
            "disk_full": "alert on disk growth rate; cap log verbosity changes with a TTL",
            "dns_config": "validate host names resolve before config pushes apply",
            "poison_message": "dead-letter after N failed attempts automatically",
            "retry_storm": "enforce retry budgets with backoff and jitter in gateway config validation",
            "false_positive": "make the synthetic alert require two regions to fail",
        }
        narrative = {
            "summary": (
                f"{a.get('name')} on {a.get('service')} ({c.get('severity')}). Root cause: "
                f"{d.get('root_cause', 'not established')}."
            ),
            "impact": c.get("severity_reason") or "see metrics",
            "went_well": well,
            "went_poorly": poorly,
            "action_items": [
                items.get(d.get("category", ""), "add a regression test for this failure mode"),
                "add an alert on the leading signal found in this investigation",
            ],
        }
        return _resp([_use("submit_postmortem", narrative)], req)


def _bayes(p: float, likelihood_ratio: float) -> float:
    p = min(0.99, max(0.01, p))
    odds = p / (1 - p) * likelihood_ratio
    return odds / (1 + odds)
