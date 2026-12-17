# Credential stuffing then success — m.alaoui

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 3). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1002-002 |
| Severity | High |
| Type | Authentication attack |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Escalate to Level 2 |

## Alert
Dozens of failed webmail (OWA-01) logins for m.alaoui over ~45 minutes from several source IPs, then one success.

## Evidence
- 34 failures over ~46 minutes
- 4 rotating source IPs (198.51.100.14/.52/.77, 203.0.113.44) — low-and-slow pacing
- One success from 198.51.100.52

## SPL used
```spl
index=* user="m.alaoui" | table _time src_ip auth_result reason | sort _time
```

## Investigation steps
Counted failures, mapped rotating sources and pace, and hunted specifically for the success.

## Findings
Distributed credential stuffing designed to dodge lockouts; the single success from an attack IP is the verdict-driver.

## Verdict & recommended response
**True Positive — Escalate to Level 2.** Force password reset, revoke sessions, check mailbox forwarding/delegate rules and attacker access, block sources.

## Lesson learned
Slow pace is deliberate evasion, not innocence. Rotating IPs + success = compromise.
