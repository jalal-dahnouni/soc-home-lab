# Shadow copies deleted — WS-FIN-04

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 3). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1002-003 |
| Severity | Critical |
| Type | Ransomware precursor |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Escalate to Level 2, isolate immediately |

## Alert
vssadmin.exe ran on WS-FIN-04 (a.bennis), followed by endpoint detections.

## Evidence
- cmd.exe → `vssadmin.exe delete shadows /all /quiet` (recovery destroyed)
- Encoded hidden PowerShell followed
- 1,240 files renamed to `.locked` in 4 minutes; EDR fired on both events

## SPL used
```spl
index=* "WS-FIN-04" | table _time datasource action process_name parent_process message | sort _time
```

## Investigation steps
Rebuilt the process chain and checked file impact afterwards.

## Findings
Classic ransomware sequence: destroy recovery, then mass-encrypt/rename. Do not wait for a ransom note.

## Verdict & recommended response
**True Positive — Escalate to Level 2, isolate immediately.** Isolate host, preserve evidence, hunt lateral movement, activate IR/ransomware process.

## Lesson learned
Shadow-copy deletion + mass rename = active ransomware until proven otherwise. Containment first.
