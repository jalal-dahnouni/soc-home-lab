# Payroll phishing — m.okafor

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 2). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1001-001 |
| Severity | High |
| Type | Phishing |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Escalate to Level 2 |

## Alert
Email from `payroll@northstar-payroll-update.example` ("confirm your direct deposit details") delivered to m.okafor.

## Evidence
- Delivered only to m.okafor; blocked/quarantined for other recipients
- DNS allowed → firewall allowed → proxy GET /login 200
- POST /login/submit 302

## SPL used
```spl
index=* user="m.okafor" | table _time datasource action url http_method status_code | sort _time
```

## Investigation steps
Traced email → DNS → firewall → proxy chain and scoped other recipients.

## Findings
Credentials likely submitted to a fake payroll page (POST). Suspected credential compromise; payroll fraud risk.

## Verdict & recommended response
**True Positive — Escalate to Level 2.** Password reset + session revocation, alert Payroll/HR to watch for direct-deposit changes, block sender/domain, hunt other recipients.

## Lesson learned
Same GET vs POST rule as Pack 1 — now applied to a payroll-themed lure.
