# SOC Home Lab — Jalal Dahnouni

SOC Tier 1 candidate based in Stafford, VA, USA. I investigate security alerts in Splunk, document evidence, reach a verdict, and escalate with a clear handoff. This repository is proof of that work: **21 simulated investigations** worked end-to-end in my own Splunk home lab, plus the SPL queries and playbooks behind them.

> **Honest framing:** every investigation here is a *simulated practice scenario* in my home lab with simulated log data (`.example` domains, documentation IP ranges). They are not real employer incidents. The value is the method: alert → evidence → timeline → verdict → response.

## Background
- **SOC Analyst Intern — Impactech (2025–2026):** alert triage, phishing investigations, Splunk/SPL, MITRE ATT&CK mapping, escalation and documentation.
- **Home lab:** Splunk Free with my own index; daily practice (see [home-lab.md](home-lab.md)).
- **TryHackMe:** Virtual SOC lab.
- 7+ years SLA-based technical support in a regulated banking environment (NCR).

## Skills demonstrated here
Splunk SPL searching and correlation · alert triage (True/False Positive judgment) · phishing analysis (email/DNS/proxy chain, GET vs POST) · credential-attack analysis (brute force vs password spray vs credential stuffing) · malware process-chain analysis · C2 beaconing and DNS tunneling detection · data-exfiltration analysis · ransomware-precursor recognition · OAuth consent-phishing analysis · lateral-movement hunting · escalation handoffs and case documentation.

## Investigations (21)
| # | Report | Type | Verdict |
|---|---|---|---|
| 1.1 | [Phishing email — fake Microsoft 365 login](investigations/pack1-ticket1-phishing-email-fake-microsoft-365-login.md) | Phishing | True Positive |
| 1.2 | [VPN brute force — j.smith](investigations/pack1-ticket2-vpn-brute-force-j-smith.md) | Brute force | True Positive |
| 1.3 | [Trojan dropper — updater.exe on WS-ACCT-09](investigations/pack1-ticket3-trojan-dropper-updater-exe-on-ws-acct-09.md) | Malware | True Positive |
| 1.4 | [Impossible travel — m.chen (session token reuse)](investigations/pack1-ticket4-impossible-travel-m-chen-session-token-reuse.md) | Suspicious login / impossible travel | True Positive |
| 1.5 | [External port scan — SRV-WEB-02](investigations/pack1-ticket5-external-port-scan-srv-web-02.md) | Port scanning | True Positive |
| 1.6 | [C2 beaconing — WS-FIN-07](investigations/pack1-ticket6-c2-beaconing-ws-fin-07.md) | C2 beaconing | True Positive |
| 1.7 | [Insider data exfiltration — k.wilson](investigations/pack1-ticket7-insider-data-exfiltration-k-wilson.md) | Data exfiltration | True Positive |
| 2.1 | [Payroll phishing — m.okafor](investigations/pack2-ticket1-payroll-phishing-m-okafor.md) | Phishing | True Positive |
| 2.2 | [Password spray — 192.0.2.143](investigations/pack2-ticket2-password-spray-192-0-2-143.md) | Authentication attack | True Positive (attack attempt) |
| 2.3 | [VendorUpdate.exe — WS-ACCT-14](investigations/pack2-ticket3-vendorupdate-exe-ws-acct-14.md) | Malware / endpoint (false alarm) | False Positive |
| 2.4 | [Impossible travel? — l.haddad](investigations/pack2-ticket4-impossible-travel-l-haddad.md) | Suspicious login | False Positive |
| 2.5 | [Internal port scan — 10.20.0.80](investigations/pack2-ticket5-internal-port-scan-10-20-0-80.md) | Port scanning | False Positive |
| 2.6 | [C2 beaconing — WS-SALES-19](investigations/pack2-ticket6-c2-beaconing-ws-sales-19.md) | C2 beaconing | True Positive |
| 2.7 | [DNS tunneling — WS-RND-11](investigations/pack2-ticket7-dns-tunneling-ws-rnd-11.md) | Data exfiltration (DNS) | True Positive |
| 3.1 | [Large overnight transfer — BACKUP-SRV-01](investigations/pack3-ticket1-large-overnight-transfer-backup-srv-01.md) | Possible data exfiltration | False Positive |
| 3.2 | [Credential stuffing then success — m.alaoui](investigations/pack3-ticket2-credential-stuffing-then-success-m-alaoui.md) | Authentication attack | True Positive |
| 3.3 | [Shadow copies deleted — WS-FIN-04](investigations/pack3-ticket3-shadow-copies-deleted-ws-fin-04.md) | Ransomware precursor | True Positive |
| 3.4 | [OAuth consent phishing — InvoiceViewer Pro](investigations/pack3-ticket4-oauth-consent-phishing-invoiceviewer-pro.md) | Suspicious OAuth consent | True Positive |
| 3.5 | [USB payload blocked — WS-HR-03](investigations/pack3-ticket5-usb-payload-blocked-ws-hr-03.md) | Removable media malware | True Positive (contained) |
| 3.6 | [Phishing link clicked, then reported — d.brown](investigations/pack3-ticket6-phishing-link-clicked-then-reported-d-brown.md) | Phishing | False Positive (no compromise) |
| 3.7 | [Lateral movement via SMB — WS-MKT-05](investigations/pack3-ticket7-lateral-movement-via-smb-ws-mkt-05.md) | Lateral movement | True Positive |

Verdict mix matters: 16 True Positives (including contained attempts closed without escalation) and 5 False Positives closed with documentation. A Tier 1 analyst who escalates everything — or closes everything — is not triaging.

## Also in this repo
- [detection-rules/spl-queries.md](detection-rules/spl-queries.md) — SPL queries with what each detects, why it matters, and how to investigate results.
- [playbooks/](playbooks/) — my triage playbooks: phishing, credential attacks, impossible travel, malware alerts.
- [home-lab.md](home-lab.md) — lab setup and workflow.

## Certifications
- Virtual SOC (TryHackMe)
- SOC Analyst Internship — Impactech
- Linux — Alison (June 2024)
- Introduction to Cybersecurity — Cisco Networking Academy (Dec 2026)

## Contact
- LinkedIn: https://www.linkedin.com/in/jalal-dahnouni-52a302269
- Location: Stafford, VA, USA (U.S. citizen, open to remote SOC Tier 1 roles)
