# Cache stampede after a cache flush

## Symptoms
- `cache_hit_rate` on redis collapses (e.g. 0.94 -> 0.05) right after a flush or restart.
- Postgres CPU spikes, query latency and statement timeouts.
- Services log large volumes of "cache miss ... loading from postgres".

## Diagnosis
- Look for an ops change touching redis (FLUSHALL, failover, restart).
- Postgres CPU is a downstream symptom, not the root cause.

## Remediation
- `toggle_flag(cache.request_coalescing, true)` so concurrent misses for the same key trigger one load.
- Let the cache warm naturally; do NOT restart postgres or redis (restarting redis empties the cache again).
