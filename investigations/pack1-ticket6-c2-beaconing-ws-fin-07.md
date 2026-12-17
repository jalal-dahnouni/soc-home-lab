# C2 beaconing — WS-FIN-07

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 1). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-0930-006 |
| Severity | Critical |
| Type | C2 beaconing |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Escalate to Level 2 |

## Alert
Repeated outbound connections from WS-FIN-07 (d.brown) to 192.0.2.88 at regular 60-second intervals, small similar sizes.

## Evidence
- 12 connections, exactly 60 seconds apart, 16:30:05–16:41:05
- Same URL path `/api/v1/checkin`, bytes_out 820–844
- IDS: "Periodic outbound beaconing"

## SPL used
```spl
index=* host="WS-FIN-07" | table _time datasource action url bytes_out | sort _time
```

## Investigation steps
Measured interval regularity and payload similarity; checked destination rarity and surrounding host activity.

## Findings
Machine-regular timing + small similar payloads + check-in style URL = command-and-control beaconing pattern, not human browsing.

## Verdict & recommended response
**True Positive — Escalate to Level 2.** Isolate the host, hunt the destination across the fleet, preserve evidence for IR, reset user credentials.

## Lesson learned
Regularity is the tell: humans are irregular, beacons are not.
