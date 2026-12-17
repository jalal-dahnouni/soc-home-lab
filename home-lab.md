# Home Lab Documentation

## Setup
- **SIEM:** Splunk Free (Splunk Enterprise) running locally, with my own index for practice data.
- **Data:** simulated SOC log datasets (CSV) that I ingest and search exactly like production logs — email, DNS, firewall, proxy, authentication, Windows process creation, endpoint/EDR, IDS, DLP, and cloud sign-in events.
- **Why simulated data:** it lets me practice full investigations — including ransomware, C2, and exfiltration chains — safely and repeatedly, with a known ground truth to check my verdict against.

## Workflow for every ticket
1. **Validate the alert** — read the raw events; confirm host, user, date, and storyline belong to the same scenario before judging.
2. **Build the timeline** — `| sort _time` (Splunk returns newest first; investigations read oldest → newest).
3. **Correlate across sources** — email → DNS → firewall → proxy; auth + MFA + device; process parent chains + network.
4. **Scope** — pivot on sender/domain/IP/hash to find other recipients, hosts, or accounts.
5. **Decide** — True Positive / False Positive / True Positive-contained, with evidence stated separately from assumptions.
6. **Respond & document** — escalation handoff or documented close; record the lesson.

## Rules I hold myself to
- The alert name is never the verdict; raw events decide.
- Firewall "allowed" does not mean safe; IDS pattern detection can overrule it.
- A page load (GET) is not credential entry (POST).
- Escalating an obvious false positive costs Tier 1 credibility — close benign activity with documentation.
- Verify asset identity and schedule (scanner, backup job, change ticket) before calling internal activity hostile.

## Practice volume
21 investigations across three practice packs (7/7 verdicts correct in each), covering phishing, brute force, password spray, credential stuffing, malware droppers, session-token reuse, port scanning, C2 beaconing, DNS tunneling, data exfiltration, ransomware precursors, OAuth consent phishing, USB malware, and SMB lateral movement.
