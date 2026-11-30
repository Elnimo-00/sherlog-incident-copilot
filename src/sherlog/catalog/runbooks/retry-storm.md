# Retry storm / cascading failure

## Symptoms
- Request rate to a service multiplies without a traffic increase at the edge.
- Logs: "retrying request ... attempt N/M" with zero backoff, "server overloaded".
- Downstream dependencies (payments, inventory, postgres) degrade as a consequence.

## Remediation
- `revert_config(change_id)` on the retry-policy change. Requires approval.
- Shed load while it drains: `toggle_flag(gateway.load_shedding, true)`.
- Scaling up alone usually just feeds the storm.
