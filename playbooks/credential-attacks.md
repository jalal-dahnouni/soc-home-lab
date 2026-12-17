# Playbook — Credential Attacks (Brute Force / Spray / Stuffing)

## Collect
- Auth logs by account AND by source IP: failures, successes, reason, MFA result, service (VPN, webmail/OWA, cloud).
- Pace and pattern: attempts per minute, distinct users, distinct source IPs.

## Triage — name the attack correctly
- **Brute force:** many passwords, ONE account, usually one source.
- **Password spray:** few passwords, MANY accounts, one source, low lockout risk.
- **Credential stuffing:** breached credential pairs, often rotating source IPs, low-and-slow pacing to dodge lockouts.
- **The verdict-driver is always the success.** Failures = attempt. Success from an attack IP = compromise.

## Verdict guide
- Failures + success from attack source → **True Positive, escalate**: reset password, revoke sessions, check mailbox rules/access, block sources.
- Failures only, no success → **True Positive attempt**: block source, monitor targeted accounts; mass resets usually unnecessary (follow org playbook).
- Legacy authentication bypassing MFA in the chain → flag as a control gap in the handoff.

## Escalate when
Any success, privileged/finance account targeted, MFA fatigue pattern (repeated pushes then approval), or rotating IPs indicating a distributed campaign.
