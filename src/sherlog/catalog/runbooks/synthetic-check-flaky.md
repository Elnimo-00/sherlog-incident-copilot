# Synthetic check failing without user impact

## Symptoms
- Synthetic probe success drops, often from a single probe region.
- Real-user error rate and latency at api-gateway are normal.

## Diagnosis
- Compare probe results per region; check whether failing probe requests reach the gateway at all.

## Remediation
- `monitor_only`. Lower severity to SEV4 and open a ticket with the synthetics owner.
- Do not roll back or restart anything for a probe-only failure.
