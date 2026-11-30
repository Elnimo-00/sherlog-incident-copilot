# Poison message crash-looping a consumer

## Symptoms
- notifications consumer logs the same message id on every crash, then "consumer restarting".
- `queue_depth` grows linearly; no messages are processed.
- Producers are healthy; their deploys are usually unrelated.

## Remediation
- `dead_letter_message(message_id)` to move the bad message to the DLQ. Requires approval.
- Do not purge the queue; that loses valid customer notifications.
