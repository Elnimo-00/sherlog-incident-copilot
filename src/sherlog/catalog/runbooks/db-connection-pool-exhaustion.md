# Database connection pool exhaustion

**Applies to:** services that hold a postgres pool (inventory, checkout, auth, payments, search)

## Symptoms
- "timeout acquiring connection from pool" errors.
- `db_pool_in_use` pinned at the configured max; latency p99 rises sharply.
- Postgres itself looks healthy (low CPU, fewer connections than usual) — the bottleneck is client side.

## Diagnosis
1. Check recent config changes to `db.pool.*` keys.
2. Compare `db_pool_in_use` against the configured `max_size`.
3. Callers (e.g. checkout) will show correlated errors; they are downstream symptoms.

## Remediation
- `revert_config(change_id)` for the pool change. Requires approval.
- Do NOT restart postgres; it is not the problem and a restart drops every connection.
