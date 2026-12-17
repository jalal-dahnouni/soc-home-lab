# Impossible travel? — l.haddad

> Simulated practice scenario investigated in my Splunk home lab (SOC Practice Pack 2). All users, hosts, and indicators are simulated lab data — not real company incidents.

| Field | Value |
|---|---|
| Ticket ID | SOC-2026-1001-004 |
| Severity | High |
| Type | Suspicious login |
| Environment | Splunk Free home lab, simulated logs |
| Verdict | False Positive — Close / monitor |

## Alert
Two successful l.haddad cloud logins, US then CA, 8 minutes apart.

## Evidence
- Same compliant device LAP-HADDAD-01 both times
- MFA accepted both times
- Second login via corporate VPN exit TOR-02 (Toronto) per reason field

## SPL used
```spl
index=* user="l.haddad" | table _time src_ip src_country auth_result reason | sort _time
```

## Investigation steps
Read the reason field and identity signals (device, MFA, VPN exit) before deciding on geography alone.

## Findings
Geography changed; identity signals did not. Corporate VPN exit explains the Canadian IP.

## Verdict & recommended response
**False Positive — Close / monitor.** Close with documentation; confirm with user only if playbook requires.

## Lesson learned
Impossible travel is a top false-positive pattern (VPN). Read the reason first — contrast Pack 1 Ticket 4.
