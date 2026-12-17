# Password spray — 192.0.2.143

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 2). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1001-002 |
| Severity | High |
| Type | Authentication attack |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive (attack attempt) — Escalate / block source IP |

## Alert
Multiple failed VPN logins from 192.0.2.143 in a short window.

## Evidence
- 20 failures across 10 distinct users in ~2 minutes, same source IP
- All "Invalid password"
- No successful login

## SPL used
```spl
index=* src_ip="192.0.2.143" | table _time user auth_result reason | sort _time
```

## Investigation steps
Pivoted by source IP to see whether one account or many were targeted, and checked for any success.

## Findings
Few passwords tried across many accounts = password spray, not brute force. Attack attempt with no confirmed compromise.

## Verdict & recommended response
**True Positive (attack attempt) — Escalate / block source IP.** Block the IP, watch targeted accounts for later success, no mass password reset for a success that never happened (per playbook).

## Lesson learned
Brute force = many passwords, one account. Spray = few passwords, many accounts.
