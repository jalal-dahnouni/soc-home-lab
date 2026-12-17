# Phishing email — fake Microsoft 365 login

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 1). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-0930-001 |
| Severity | High |
| Type | Phishing |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Escalate to Level 2 |

## Alert
Inbound email from `security@m365-security.example` ("Urgent: Your Microsoft 365 password expires today") delivered to `c.allen`, followed by network activity from the recipient host to an external login page.

## Evidence
- Email delivered to c.allen 14:20:11 UTC; same message blocked for j.garcia and quarantined for r.patel (sender-reputation / URL-sandbox rules)
- DNS query for `secure-m365-login.example` from WS-SALES-05 14:21:03
- Firewall allowed connection to 203.0.113.45:443
- Proxy `GET /login` 200, then `POST /login/submit` 302 at 14:21:42

## SPL used
```spl
index=* user="c.allen" | table _time datasource action url http_method status_code | sort _time
```

## Investigation steps
Correlated email → DNS → firewall → proxy events for the user/host in time order; checked other recipients of the same sender to scope the campaign.

## Findings
The user reached the fake login page and submitted data (POST). A POST proves data was sent to the page; the logs do not show exactly what was typed, so credential compromise is suspected, not confirmed.

## Verdict & recommended response
**True Positive — Escalate to Level 2.** Force password reset, revoke sessions, hunt for the sender/domain across all mailboxes, block the domain, check for subsequent logins with the account.

## Lesson learned
Page loaded (GET) is not credentials entered (POST). The proxy log is the decisive witness.
