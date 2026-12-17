# Impossible travel — m.chen (session token reuse)

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 1). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-0930-004 |
| Severity | High |
| Type | Suspicious login / impossible travel |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Escalate |

## Alert
Two successful sign-ins for `m.chen`: US, then DE 13 minutes later.

## Evidence
- 15:40:03 US login, password + MFA accepted
- 15:52:18 DE login from 203.0.113.142, reason: "Valid session token"
- MFA event: bypassed — existing session token

## SPL used
```spl
index=* user="m.chen" | table _time src_ip src_country auth_result reason | sort _time
```

## Investigation steps
Compared both sessions: source, country, device/MFA signals, and the reason field — not just the geography.

## Findings
No new MFA challenge in DE; access came from a reused session token. Consistent with session hijacking rather than travel or VPN.

## Verdict & recommended response
**True Positive — Escalate.** Revoke all sessions/tokens, force password reset + MFA re-registration, review mailbox/cloud activity from the DE session.

## Lesson learned
Impossible travel is a signal, not proof — the reason field decides. Here it pointed to token theft.
