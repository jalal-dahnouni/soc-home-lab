# Internal port scan — 10.20.0.80

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 2). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1001-005 |
| Severity | Medium |
| Type | Port scanning |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | False Positive — Close referencing VULN-2210 |

## Alert
Internal host 10.20.0.80 probed multiple ports on SRV-APP-07.

## Evidence
- Source identified as SCAN-HOST-01 (authorized vulnerability scanner)
- Activity inside scheduled scan window; IDS notes scheduled context (VULN-2210)
- Probes blocked

## SPL used
```spl
index=* src_ip="10.20.0.80" | table _time dest_ip dest_port action | sort _time
```

## Investigation steps
Verified source asset identity and schedule before treating an internal scan as hostile.

## Findings
Authorized scheduled vulnerability scanning, not an attacker.

## Verdict & recommended response
**False Positive — Close referencing VULN-2210.** Close with scanner/schedule reference; keep scanner allow-listing current.

## Lesson learned
Hostname/IP alone proves nothing — verify asset inventory and ticket/schedule.
