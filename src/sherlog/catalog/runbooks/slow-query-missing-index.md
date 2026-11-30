# Slow queries / missing index

## Symptoms
- postgres logs `duration: NNNN ms statement: ...` for a new query shape, often with `Seq Scan`.
- Postgres CPU climbs; every service that shares the database gets slower (auth, inventory).
- Typically introduced by a feature flag or deploy that enables a new query.

## Remediation
- Turn the flag off: `toggle_flag(<flag>, false)`. Requires approval.
- Follow-up: add the index (`CREATE INDEX CONCURRENTLY`) in a reviewed migration, then re-enable.
