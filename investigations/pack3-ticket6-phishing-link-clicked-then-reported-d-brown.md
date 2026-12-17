# Phishing link clicked, then reported — d.brown

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 3). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1002-006 |
| Severity | Medium |
| Type | Phishing |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | False Positive (no compromise) — Close, commend the user |

## Alert
d.brown clicked a suspicious helpdesk link, then reported the email to SOC.

## Evidence
- Chain stops at GET /login 200
- No POST to /login/submit — no credentials entered
- User self-reported 4 minutes later

## SPL used
```spl
index=* user="d.brown" | table _time datasource action url http_method status_code | sort _time
```

## Investigation steps
Traced how far the click went in proxy logs, specifically checking for a credential POST.

## Findings
Click without credential submission, plus fast self-report. No compromise.

## Verdict & recommended response
**False Positive (no compromise) — Close, commend the user.** Close, thank/reinforce reporting behavior, block sender/domain, scope other recipients.

## Lesson learned
Click ≠ compromise. The POST is the credential-entry signal.
