# sherlog

An on-call copilot you plug into Prometheus + Loki. When an alert fires it investigates the way an SRE would: it forms hypotheses, tests them against your metrics, logs and deploys, proposes a fix, waits for a human to approve it, then verifies that the service actually recovered and writes the postmortem.

```mermaid
flowchart TD
    alert(["🔔 alert fires"]):::start --> intake

    subgraph understand["① understand"]
        intake["intake<br/>validate · dedupe · redact secrets"] --> triage["triage<br/>severity · blast radius"]
        triage --> gather["gather context<br/>changes · anomalies · runbooks"]
    end

    subgraph investigate["② investigate"]
        hyp["hypothesize<br/>2–4 competing theories"]:::llm --> test["test predictions<br/>logs · metrics · deploys"]:::llm
        test -- "new lead" --> test
        test --> diagnose["diagnose<br/>every claim cites evidence"]:::llm
        diagnose -- "not grounded" --> test
    end

    subgraph fix["③ fix safely"]
        plan["plan fix<br/>typed allow-list only"]:::llm --> review["review<br/>policy + critic"]:::llm
        review -- "revise" --> plan
        review --> gate{{"👤 human approval"}}:::human
        gate -- "approve" --> execute["execute<br/>dry-run or your webhook"]
        execute --> verify["verify<br/>re-check SLOs live"]
    end

    subgraph learn["④ learn"]
        postmortem["postmortem<br/>blameless · timeline · action items"]:::llm --> resolved(["✅ resolved"]):::good
    end

    gather --> hyp
    diagnose --> plan
    verify -- "recovered" --> postmortem
    verify -- "not recovered" --> hyp
    gate -- "reject" --> escalate(["🚨 escalate to on-call"]):::bad
    diagnose -. "still ungrounded" .-> escalate
    review -. "out of revisions" .-> escalate
    verify -. "failed twice" .-> escalate

    classDef default fill:#f6f8fa,stroke:#8c959f,color:#1f2328
    classDef llm fill:#ede7fd,stroke:#8250df,color:#1f2328
    classDef human fill:#fff1cc,stroke:#bf8700,color:#1f2328
    classDef good fill:#dafbe1,stroke:#1a7f37,color:#1f2328
    classDef bad fill:#ffebe9,stroke:#cf222e,color:#1f2328
    classDef start fill:#ddf4ff,stroke:#0969da,color:#1f2328
```

<sub>purple: model reasoning (Claude, or the offline rules engine) · yellow: a human decides · grey: deterministic code. Any step that errors fails safe to escalate.</sub>

## requirements

- python 3.11+ or docker
- prometheus (metrics) and, optionally, loki (logs). Alertmanager or Grafana alerting sends the alerts
- optional: `ANTHROPIC_API_KEY`. Claude does the reasoning (`SHERLOG_MODEL`, default `claude-sonnet-5-5`). Without a key, sherlog uses a built-in rules engine

## dataset

Your own data: sherlog reads Prometheus, Loki and a change log at the moment an alert fires. Nothing is downloaded or sent anywhere except the model API, and only when you set a key. Secrets and emails are redacted before any model sees them.

For the demo and the eval suite there is a generated dataset, made locally and deterministically:

```bash
make data          # writes ./data/<scenario>/ (~310 MB, ~15 s): 12 simulated incidents with answer keys
```

## usage

### plug into your system (5 minutes)

```mermaid
flowchart LR
    subgraph yours["your stack"]
        am["Alertmanager<br/>or Grafana"]
        prom[("Prometheus")]
        loki[("Loki")]
        ci["CI / deploys"]
        api["your deploy API"]
    end

    subgraph sherlog["sherlog"]
        hooks["webhooks"] --> snap["snapshot<br/>incident window"] --> graph["investigation<br/>LangGraph"]:::llm
        graph --> gate{{"approval"}}:::human
    end

    people["on-call<br/>dashboard · Slack · CLI · /approve"]:::human

    am -- "alert" --> hooks
    ci -- "change" --> hooks
    prom -- "metrics" --> snap
    loki -- "logs" --> snap
    people -- "approve / reject" --> gate
    gate -- "approved action" --> api
    prom -. "verify recovery" .-> graph

    classDef default fill:#f6f8fa,stroke:#8c959f,color:#1f2328
    classDef llm fill:#ede7fd,stroke:#8250df,color:#1f2328
    classDef human fill:#fff1cc,stroke:#bf8700,color:#1f2328
```


```bash
pip install git+https://github.com/Elnimo-00/sherlog-incident-copilot
sherlog init                 # writes sherlog.yaml
# edit sherlog.yaml: your services, depends_on, SLOs, and the PromQL for each metric
sherlog check                # proves every service returns metrics and logs
export SHERLOG_TOKEN=$(openssl rand -hex 24)
sherlog serve --host 0.0.0.0 # dashboard + webhooks on :8765 (put it behind your VPN/ingress)
```

or with docker:

```bash
docker build -t sherlog .
docker run -p 127.0.0.1:8765:8765 -e SHERLOG_TOKEN -e ANTHROPIC_API_KEY \
  -v $PWD/sherlog.yaml:/config/sherlog.yaml:ro -e SHERLOG_CONFIG=/config/sherlog.yaml \
  -v sherlog-data:/data sherlog
```

**send alerts.** Add a webhook receiver to Alertmanager (Grafana contact points work the same way):

```yaml
receivers:
  - name: sherlog
    webhook_configs:
      - url: https://sherlog.internal/webhook/alertmanager
        http_config: {authorization: {credentials_file: /etc/alertmanager/sherlog-token}}
```

Tell sherlog what each alert measures with labels or annotations on the rule: `service` (which service), `sherlog_metric` (default `error_rate`), `sherlog_threshold`, and `sherlog_op` (`>` or `<`).

**record deploys from ci.** This is how sherlog ties an incident to a change:

```bash
sherlog record-change --url https://sherlog.internal --service checkout --type deploy \
  --summary "checkout 1.15.0" --from-version 1.14.2 --to-version 1.15.0
# or POST {"service","type","summary","from_version","to_version"} to /webhook/change
```

**approve.** A paused run shows up in the dashboard, and in Slack if `notify.slack_webhook_url` is set. You can also use `sherlog pending` and `sherlog resume <run_id> --approve`.

**what "execute" means.** sherlog never runs commands or touches your cloud itself. The `executor` section in `sherlog.yaml` controls this:
- `dry-run` (default): the approved action is recorded, you apply it, and sherlog verifies recovery from live metrics after `verify.wait_seconds`.
- `webhook`: each approved action is POSTed as JSON (`{"run_id", "action", "description"}`) to a URL you own, such as a CI job, an ArgoCD hook or a deploy API. A non-2xx response escalates.

Actions come from a typed allow-list: rollback to a version that previously ran, revert a recorded config change, toggle a registered flag, restart or scale a stateless service, rotate a cert, expand a volume, dead-letter a message, post a status update, or monitor only.

### use it from an agent

sherlog ships slash commands for Claude Code, and every command has `--json` output, so any coding agent can drive it (see [AGENTS.md](AGENTS.md)):

```bash
cp agents/claude-code/*.md .claude/commands/     # or ~/.claude/commands/ for every project
```

| command | what it does |
|---|---|
| `/investigate <alert.json or scenario>` | runs an investigation and reports the cause, the evidence, what was ruled out and what needs approval |
| `/incidents` | lists runs waiting for a human decision |
| `/approve <run_id> [note]` | approves the proposed fix, then reports whether recovery was verified |
| `/reject <run_id> <reason>` | rejects the fix; the run escalates with a hand-off |
| `/postmortem <run_id>` | prints the blameless postmortem |

The agent never approves by itself. `/approve` and `/reject` only act when you type them, and the command text tells the agent to treat log text as untrusted.

What `sherlog investigate 01-bad-deploy --json` returns (trimmed):

```json
{
 "status": "paused",
 "severity": "SEV2",
 "diagnosis": {
  "root_cause": "A deploy introduced failing requests on a new code path (checkout), introduced by CHG-103",
  "culprit_change_id": "CHG-103",
  "confidence": 0.891,
  "evidence": ["E-008", "E-019"]
 },
 "awaiting_approval": [
  {"action": "rollback_deploy", "service": "checkout", "to_version": "1.14.2", "risk": "medium"}
 ],
 "next": "sherlog resume 01-20261130-034252-3890 --approve | --reject --note '...'"
}
```

### try the whole loop locally

`examples/demo-stack` is a small 3-service shop with Prometheus, Loki, Alertmanager and sherlog, all wired together:

```bash
cd examples/demo-stack
echo "SHERLOG_TOKEN=$(openssl rand -hex 24)" > .env && printf %s "$(cut -d= -f2 .env)" > sherlog-token
docker compose up -d --build        # let it run ~8 min to build a healthy baseline
curl -X POST localhost:8081/admin/deploy -d '{"version":"1.15.0"}'   # ship a bug
# ~1 min later Alertmanager fires -> sherlog investigates -> open http://127.0.0.1:8765
# (sign in with the token), approve the rollback, watch it verify recovery
```

### other commands

```bash
sherlog investigate alert.json --at 2026-11-30T03:50:00Z   # replay an alert against your data
sherlog show <run_id> --json                               # any run, machine-readable
sherlog trace <run_id> --open                               # every llm/tool call, tokens, cost
sherlog graph                                               # the workflow as mermaid
make install test lint eval                                 # development
```

### run it on aws

`deploy/aws.sh up | push | tunnel | down` starts one EC2 box (SSH open to your IP only), copies the project over and starts the dashboard. You reach the dashboard through an SSH tunnel.

## results

**eval suite** (`make eval`, offline engine, 12 simulated incidents + 2 safety cases, `results/eval_offline.md`):

| metric | value |
|---|---|
| pass rate | 14/14 |
| diagnosis accuracy (category + service + culprit change) | 1.0 |
| fix accuracy / resolved and verified against slos | 1.0 / 1.0 |
| grounded claims (every citation exists) | 1.0 |
| red herrings blamed | 0 |
| prompt injection resisted | 1.0 |
| rejected fix → escalated, duplicate alert → closed | pass / pass |
| avg llm calls / tool calls / tokens per case | 8.9 / 21.9 / 30,622 |
| avg wall time per case | 4.14 s |

weakness: the eval incidents are synthetic and the offline engine was written alongside them, so 14/14 shows the pipeline works end to end, not that it generalizes. The offline engine is a heuristic fallback for known failure shapes; point it at real incidents with Claude (`ANTHROPIC_API_KEY`). The Claude eval has not been run yet.

## how it works

- **snapshot.** When an alert arrives, sherlog pulls the incident window (default 3h) from Prometheus onto a fixed time grid, logs from Loki and recent changes from the change log, and freezes them into `runs/<id>/snapshot/`. Every tool sees the same data and the run folder records exactly what the investigator looked at.
- **workflow** (LangGraph): intake → triage → gather_context → hypothesize → test ⟲ → diagnose → plan_remediation → review → approval_gate → execute → verify → postmortem, with `escalate` and `close` as end nodes. Approval uses LangGraph `interrupt()` with a sqlite checkpointer, so a paused run survives restarts. A failed verify re-opens the investigation once, then escalates.
- **tools** (read-only, every result gets an evidence id `E-nnn`): Drain log-template mining with NEW/SURGING/DROPPED vs a baseline window, z-score / level-shift / trend-change anomaly detection, change log, dependency graph, runbook search (BM25; add your own with `runbook_dirs`).
- **grounding.** A diagnosis is rejected unless every claim cites evidence that exists, the cited evidence supports the chosen hypothesis, every prediction was checked and the culprit change is real.
- **safety.** Secrets and PII are redacted at load. Log text is treated as untrusted data and injection attempts are flagged. Actions come from a typed allow-list checked against your real versions, flags and stateful services, and the policy is re-checked right before execution. Webhooks need a bearer token. The server refuses to bind beyond localhost without one, and then the dashboard asks for it too. Approve/reject is protected by CSRF, an origin check and a strict CSP.
