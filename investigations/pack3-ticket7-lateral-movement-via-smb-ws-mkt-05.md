# Lateral movement via SMB — WS-MKT-05

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 3). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1002-007 |
| Severity | Critical |
| Type | Lateral movement |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Escalate to Level 2 |

## Alert
WS-MKT-05 (r.elami) opened SMB connections to four internal hosts within minutes.

## Evidence
- psexec.exe launched from cmd.exe on WS-MKT-05
- Allowed SMB (445) to SRV-FILE-02, SRV-APP-07, WS-FIN-12, WS-RND-08 in 7 minutes
- IDS flagged the pattern

## SPL used
```spl
index=* "WS-MKT-05" | table _time datasource dest_ip dest_port action process_name message | sort _time
```

## Investigation steps
Checked what ran on the source first, then the connection pattern and targets.

## Findings
Admin tool in a standard user's hands + rapid multi-host SMB = lateral movement in progress.

## Verdict & recommended response
**True Positive — Escalate to Level 2.** Isolate source host first, then hunt each target for new services, scheduled tasks, and processes.

## Lesson learned
Firewall "allowed" does not mean safe — IDS pattern detection wins.
