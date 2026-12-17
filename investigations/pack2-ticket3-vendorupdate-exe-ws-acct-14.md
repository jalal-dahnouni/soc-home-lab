# VendorUpdate.exe — WS-ACCT-14

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 2). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1001-003 |
| Severity | Medium |
| Type | Malware / endpoint (false alarm) |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | False Positive — Close with documentation |

## Alert
WS-ACCT-14 executed VendorUpdate.exe; endpoint protection flagged updater-like behavior.

## Evidence
- Parent process: ccmexec.exe (SCCM software deployment)
- User: admin.service
- File signed "Northstar Software Ltd"; change CHG-4417 in logs
- EDR action: allowed after behavioral flag

## SPL used
```spl
index=* host="WS-ACCT-14" | table _time datasource action process_name parent_process file_name | sort _time
```

## Investigation steps
Checked parent process, signer, account, and change context before judging the executable name.

## Findings
Legitimate IT deployment through SCCM under a change record. The alert name sounded malicious; the context was not.

## Verdict & recommended response
**False Positive — Close with documentation.** Close referencing CHG-4417; suggest tuning the detection for signed SCCM deployments.

## Lesson learned
Parent process + signer + change ticket beat the alert name.
