# VPN brute force — j.smith

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 1). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-0930-002 |
| Severity | Medium |
| Type | Brute force |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Escalate |

## Alert
Multiple failed VPN authentication attempts against `j.smith` from 198.51.100.77 (RU) targeting VPN-GW-01.

## Evidence
- 11 failed logins, "Invalid password", every ~18 seconds from 14:30:00
- Then one success at 14:33:30 from the same source IP: "Password accepted; legacy authentication"
- SIEM correlation: "Multiple authentication failures followed by success"

## SPL used
```spl
index=* user="j.smith" | table _time src_ip auth_result reason | sort _time
```

## Investigation steps
Counted failures, checked source consistency and pace, and looked specifically for any success after the failure run.

## Findings
Many failures followed by a success from the attacking IP means the account was most likely compromised. Legacy authentication also bypassed MFA.

## Verdict & recommended response
**True Positive — Escalate.** Disable/reset the account, revoke sessions, block the source IP, review VPN activity after the success, disable legacy authentication.

## Lesson learned
Failures alone are an attempt; failures + success from the attack IP = compromise until proven otherwise.
