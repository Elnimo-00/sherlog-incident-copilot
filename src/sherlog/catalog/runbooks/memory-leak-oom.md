# Memory leak and OOMKilled restarts

## Symptoms
- `memory_mb` grows steadily (linear trend) since a deploy, then saw-tooths as containers hit the limit.
- Logs: "terminated: OOMKilled", frequent "starting <service> version=...".
- Latency and errors spike around each restart.

## Diagnosis
1. Run change-point detection on `memory_mb` over the full window; the trend onset usually matches a deploy.
2. Correlate the trend onset with `get_changes` deploy timestamps.
3. GC pause warnings that exist in the baseline are normal noise.

## Remediation
- `restart_service(service)` buys time but the leak will return.
- `rollback_deploy(service, to_version=<version before trend onset>)` is the real fix.
