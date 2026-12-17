# Playbook — Impossible Travel / Suspicious Login

## Collect
- Both sessions: source IP/country, device ID and compliance, MFA result, and the **reason field** (VPN exit, session token, password+MFA).
- Surrounding logins for the account; mailbox/cloud activity after the suspicious session.

## Triage
1. Read the reason first. Corporate VPN exit + same compliant device + MFA accepted = geography changed, identity did not → likely **False Positive**.
2. "Valid session token" with MFA bypassed from a foreign IP = possible **session hijacking** → True Positive.
3. New device + no MFA + unusual hour strengthens the malicious case; known device + MFA weakens it.
4. Impossible travel is a signal, not proof — it is one of the most common false positives (VPN).

## Verdict guide
- VPN exit explained, identity signals consistent → **Close / monitor** with documentation.
- Token reuse, MFA bypass, or unexplained foreign success → **Escalate**: revoke sessions/tokens, force reset + MFA re-registration, review account activity.

## Escalate when
Session-token reuse, MFA bypass/fatigue, or post-login mailbox/data access from the suspicious session.
