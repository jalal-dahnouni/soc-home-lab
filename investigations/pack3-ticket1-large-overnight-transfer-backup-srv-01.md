# Large overnight transfer — BACKUP-SRV-01

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 3). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1002-001 |
| Severity | Low |
| Type | Possible data exfiltration |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | False Positive — Close with documentation |

## Alert
DLP flagged a 48 GB transfer at 02:00 from BACKUP-SRV-01.

## Evidence
- Mover: service account svc.backup
- Destination 10.20.9.10 is internal (backup vault)
- Job BKUP-NIGHTLY-118 inside scheduled 02:00–04:00 window

## SPL used
```spl
index=* "BACKUP-SRV-01" | table _time datasource action user bytes_out message | sort _time
```

## Investigation steps
Checked identity, destination (internal vs external, RFC 1918), and schedule — not just byte count.

## Findings
Scheduled backup working as designed. DLP alerts on volume, not intent.

## Verdict & recommended response
**False Positive — Close with documentation.** Close referencing job/schedule; suggest DLP tuning for known backup flows.

## Lesson learned
Identity + internal destination + schedule beat a scary byte count.
