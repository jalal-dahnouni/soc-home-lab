# External port scan — SRV-WEB-02

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 1). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-0930-005 |
| Severity | Medium |
| Type | Port scanning |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Close (no escalation) |

## Alert
External host 203.0.113.66 probed 16 unique ports on SRV-WEB-02 (10.20.3.15) in 35 seconds.

## Evidence
- 16 destination ports in 35 seconds (21, 22, 23, 25, 53, 110, 135, 139, 143, 445, 3389, 5985, 8080, 8443 blocked; 80/443 allowed as public web ports)
- IDS detected "TCP SYN port scan"
- No follow-on exploitation or successful sensitive-port connection

## SPL used
```spl
index=* src_ip="203.0.113.66" | table _time dest_ip dest_port action | sort _time
```

## Investigation steps
Identified the scan pattern, targeted ports, and connection outcomes; checked for activity immediately after the scan.

## Findings
A real external scan, but everything sensitive was blocked and nothing followed. True Positive detection, no intrusion.

## Verdict & recommended response
**True Positive — Close (no escalation).** Document, confirm firewall rules, consider blocking the source per policy, monitor for return activity.

## Lesson learned
A True Positive does not always mean escalate. Blocked scan + no follow-on = close with documentation.
