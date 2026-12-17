# DNS tunneling — WS-RND-11

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 2). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1001-007 |
| Severity | Critical |
| Type | Data exfiltration (DNS) |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Escalate to Level 2 |

## Alert
WS-RND-11 (k.wilson) making many long, unique DNS queries to upload-data-sync.example.

## Evidence
- Long unique subdomains under one parent domain
- nslookup.exe -type=TXT launched from cmd.exe
- DLP summary: 120+ unique queries in 15 minutes

## SPL used
```spl
index=* host="WS-RND-11" datasource=dns | table _time url | sort _time
```

## Investigation steps
Analyzed query length, uniqueness, volume, and the process generating the queries.

## Findings
Classic DNS tunneling pattern: data encoded in subdomains, TXT queries, high unique-query volume.

## Verdict & recommended response
**True Positive — Escalate to Level 2.** Isolate host, block parent domain, scope data accessed, hunt other hosts querying the domain.

## Lesson learned
State confirmed evidence separately from summary evidence (sample queries vs DLP count).
