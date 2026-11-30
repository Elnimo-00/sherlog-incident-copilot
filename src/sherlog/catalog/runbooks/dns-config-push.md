# Bad DNS / config push

## Symptoms
- `lookup <host>: no such host` or `dial tcp ... connection refused` right after a config push.
- Host names in errors that do not exist in the service graph (typos).

## Remediation
- `revert_config(change_id)`. Requires approval.
- Verify: errors stop within one config-reload interval (~60s).
