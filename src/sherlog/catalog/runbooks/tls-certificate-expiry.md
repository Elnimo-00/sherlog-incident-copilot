# Expired TLS / mTLS client certificate

## Symptoms
- `x509: certificate has expired or is not yet valid` on outbound calls.
- Every call to the affected peer fails at once (step change to ~100% errors), with no deploy.
- Earlier warnings: "client certificate ... expires in Nm".

## Remediation
- `rotate_cert(service)` issues a fresh client cert from the internal CA. Requires approval.
- Follow-up: add expiry alerting at 14 days.
