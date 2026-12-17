# USB payload blocked — WS-HR-03

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 3). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1002-005 |
| Severity | Medium |
| Type | Removable media malware |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive (contained) — Close, no escalation |

## Alert
Endpoint protection blocked an executable launched from a USB drive on WS-HR-03 (j.garcia).

## Evidence
- `E:\Invoice_Q3.exe` launched from USB
- Blocked and quarantined the same second; no child processes
- Follow-up full scan clean; no persistence

## SPL used
```spl
index=* "WS-HR-03" | table _time datasource action process_name file_name message | sort _time
```

## Investigation steps
Verified whether anything executed or persisted after the block.

## Findings
Real attack attempt, fully contained by the control. True Positive — contained is not a False Positive.

## Verdict & recommended response
**True Positive (contained) — Close, no escalation.** Document, user security-awareness coaching, confirm USB policy.

## Lesson learned
Escalation is for live compromise, not stopped attempts.
