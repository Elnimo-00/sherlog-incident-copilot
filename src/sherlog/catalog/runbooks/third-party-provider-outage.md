# Third-party payment provider (PayCore) outage

## Symptoms
- payments logs `paycore ... returned 503` / timeouts to api.paycore.example.
- Our own code paths are fine; errors are only on provider calls.
- A recent payments deploy may be present — check whether it served traffic successfully before onset.

## Remediation
- This is not our fault: do NOT roll back deploys; it will not help and adds risk.
- `toggle_flag(payments.fallback_provider, true)` to route charges to the secondary provider. Requires approval.
- `post_status_update(text)` to inform customers that card payments are degraded.
- Watch https://status.paycore.example and switch back when they recover.
