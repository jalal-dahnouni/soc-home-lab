# OAuth consent phishing — InvoiceViewer Pro

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 3). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1002-004 |
| Severity | High |
| Type | Suspicious OAuth consent |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Escalate to Level 2 |

## Alert
t.nguyen granted "InvoiceViewer Pro" mailbox access; the app began reading messages via API.

## Evidence
- Unverified publisher
- Broad scopes: Mail.ReadWrite + offline_access
- ~690 KB of mailbox API reads in 20 minutes right after consent

## SPL used
```spl
index=* user="t.nguyen" datasource=cloud | table _time event_type action url bytes_out message | sort _time
```

## Investigation steps
Reviewed publisher verification, requested scopes, and post-consent API volume.

## Findings
Consent phishing: user consent does not make an app legitimate. A consented app keeps access even after a password change until the grant is revoked.

## Verdict & recommended response
**True Positive — Escalate to Level 2.** Revoke the OAuth grant first, then reset password, review mailbox rules and data accessed, hunt other consenters.

## Lesson learned
Check publisher + scopes before trusting "the user clicked allow".
