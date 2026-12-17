# Insider data exfiltration — k.wilson

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 1). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-0930-007 |
| Severity | Critical |
| Type | Data exfiltration |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Escalate to Level 2 |

## Alert
Unusually large outbound transfer from WS-RND-11 (k.wilson) to 203.0.113.200, far above baseline.

## Evidence
- 17:10 user archived `D:\Projects\Confidential\*` with 7z.exe into project_backup.7z (486 MB)
- Five proxy uploads to `personal-fileshare.example/upload` totalling >450 MB
- DLP alert: cumulative upload exceeded 450 MB to unsanctioned file-sharing site

## SPL used
```spl
index=* host="WS-RND-11" | table _time datasource action url bytes_out file_name | sort _time
```

## Investigation steps
Correlated file-access/process logs with proxy uploads to identify who staged the data, what it was, and where it went.

## Findings
Deliberate staging (archiving a Confidential folder) followed by upload to a personal file-sharing site. Insider exfiltration pattern.

## Verdict & recommended response
**True Positive — Escalate to Level 2.** Preserve evidence, involve HR/Legal per insider-threat process, disable external sharing/access as directed, scope other uploads by the user.

## Lesson learned
Staging + unsanctioned destination + volume vs baseline separates exfiltration from normal work.
