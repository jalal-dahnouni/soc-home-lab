# C2 beaconing — WS-SALES-19

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 2). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1001-006 |
| Severity | Critical |
| Type | C2 beaconing |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Escalate to Level 2, isolate host |

## Alert
WS-SALES-19 (p.osei) connecting outbound at regular intervals.

## Evidence
- WINWORD.EXE spawned encoded hidden PowerShell (`-enc`) immediately before connections
- Perfectly regular 60-second allowed connections to a rare external domain
- Small, similar byte counts

## SPL used
```spl
index=* host="WS-SALES-19" | table _time datasource action process_name parent_process url | sort _time
```

## Investigation steps
Correlated process execution on the host with the network timing pattern.

## Findings
Execution chain plus beaconing = compromise, not just suspicious traffic.

## Verdict & recommended response
**True Positive — Escalate to Level 2, isolate host.** Isolate, hunt domain/hash fleet-wide, reset credentials, preserve evidence.

## Lesson learned
Beaconing + a malicious parent process removes all doubt.
