# High 5xx rate after a deploy

**Applies to:** any stateless service (checkout, search, inventory, auth, payments, api-gateway)

## Symptoms
- Error rate climbs within minutes of a rollout finishing.
- New exception templates (KeyError, NullPointerException, panic, unhandled exception) that were absent before the deploy.
- Errors carry the new `version` field.

## Diagnosis
1. List deploys in the 30 minutes before error onset (`get_changes`).
2. Compare log templates before/after (`top_log_patterns`); look for templates that are new.
3. Confirm the errors only come from pods on the new version.
4. Rule out unrelated deploys: a deploy to a service whose error rate did not move is a coincidence.

## Remediation
- `rollback_deploy(service, to_version=<previous version>)`. Requires approval.
- Verify: error rate back under SLO (1%) within 10 minutes.
