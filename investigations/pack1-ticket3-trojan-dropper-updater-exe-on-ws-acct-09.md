# Trojan dropper — updater.exe on WS-ACCT-09

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 1). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-0930-003 |
| Severity | Critical |
| Type | Malware |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | True Positive — Escalate to Level 2 / Incident Response |

## Alert
Endpoint WS-ACCT-09 (s.turner) executed `updater.exe`; endpoint protection flagged trojan-like behavior.

## Evidence
- 15:02:14 macro document `Invoice_8841.docm` opened from email
- WINWORD.EXE spawned hidden encoded PowerShell (`-enc`)
- DNS + proxy download of `updater.exe` from `cdn-update-service.example`
- updater.exe ran from Temp, parent = powershell.exe
- EDR quarantined the file and isolated the host automatically

## SPL used
```spl
index=* host="WS-ACCT-09" | table _time datasource action process_name parent_process file_name | sort _time
```

## Investigation steps
Rebuilt the full execution chain: email attachment → Office → PowerShell → download → execution → EDR action; checked scope by file hash.

## Findings
Classic macro-malware chain. The payload executed before quarantine, so the host must be treated as compromised even though containment fired.

## Verdict & recommended response
**True Positive — Escalate to Level 2 / Incident Response.** Keep host isolated, hunt the hash/domain enterprise-wide, reset user credentials, reimage per IR process.

## Lesson learned
Parent process tells the story: Office spawning encoded PowerShell is never normal updater behavior.
