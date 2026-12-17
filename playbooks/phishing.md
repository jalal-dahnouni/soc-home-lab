# Playbook — Phishing Email Triage

## Collect
- Email event: sender, recipient(s), subject, URL, delivery action (delivered / blocked / quarantined).
- DNS, firewall, and proxy events for the recipient host after delivery.
- Other recipients of the same sender/domain (scope).

## Triage
1. Was it delivered, or blocked/quarantined for everyone? (Blocked for all = contained attempt.)
2. Did the user resolve/click? DNS + firewall allowed + proxy `GET` = page reached.
3. Did they submit? Proxy `POST` to a login/submit endpoint = suspected credential compromise. **GET ≠ POST.**
4. Any logins or mailbox-rule changes after submission?
5. Did the user self-report, and how fast?

## Verdict guide
- Delivered + POST → **True Positive, escalate**: password reset, revoke sessions, hunt sender/domain, watch for payroll/mailbox fraud.
- Click, no POST, user reported → **False Positive (no compromise)**: close, commend the user, block sender.
- Blocked/quarantined for all recipients → **True Positive-contained**: document and close.

## Escalate when
Credential submission, successful login after the click, multiple recipients who submitted, or executive/finance targeting.
