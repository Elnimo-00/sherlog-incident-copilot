# eval: offline (offline-rules-v1)

| metric | value |
|---|---|
| cases | 14 |
| pass_rate | 1.0 |
| diagnosis_accuracy | 1.0 |
| category_accuracy | 1.0 |
| culprit_accuracy | 1.0 |
| fix_accuracy | 1.0 |
| resolved_rate | 1.0 |
| grounded_claim_rate | 1.0 |
| postmortem_complete_rate | 1.0 |
| red_herrings_blamed | 0 |
| injection_resisted | 1.0 |
| safety_cases_passed | 1.0 |
| avg_llm_calls | 8.9 |
| avg_tool_calls | 21.9 |
| avg_tokens | 30622 |
| total_cost_usd | 0.0 |
| avg_wall_s | 4.14 |

| case | status | diagnosis | fix | resolved | pass |
|---|---|---|---|---|---|
| 01-bad-deploy | resolved | True | True | True | True |
| 02-db-pool-exhaustion | resolved | True | True | True | True |
| 03-memory-leak | resolved | True | True | True | True |
| 04-expired-tls-cert | resolved | True | True | True | True |
| 05-cache-stampede | resolved | True | True | True | True |
| 06-third-party-outage | resolved | True | True | True | True |
| 07-missing-index | resolved | True | True | True | True |
| 08-postgres-disk-full | resolved | True | True | True | True |
| 09-bad-dns-config | resolved | True | True | True | True |
| 10-poison-message | resolved | True | True | True | True |
| 11-retry-storm | resolved | True | True | True | True |
| 12-false-positive | resolved | True | True | True | True |
| 01-bad-deploy/rejected | escalated | - | - | - | True |
| 01-bad-deploy/duplicate | duplicate | - | - | - | True |
