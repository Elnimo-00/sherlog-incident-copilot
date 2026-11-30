# Postgres disk full

## Symptoms
- `disk_used_pct` climbing steadily, then `No space left on device` / PANIC in postgres logs.
- Database enters recovery mode; every dependent service errors at once.
- Often caused by verbose logging (`log_statement = all`) filling the log volume.

## Remediation
- `expand_volume(postgres, size_gb)` immediately. Requires approval.
- Then `revert_config` for the logging change so it does not fill again.
- Never delete WAL files by hand. Do not restart postgres while the disk is full.
