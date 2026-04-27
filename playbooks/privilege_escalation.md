# Privilege Escalation Response Playbook

**Rules:** DET-007 (Priv Esc), DET-016 (Unauthorized Admin)
**MITRE:** T1068 — Privilege Escalation, T1078 — Valid Accounts
**Severity:** Critical / High

## Indicators

- Process or user gained admin/root privileges outside change management
- Non-admin user accessing administrative endpoints

## Triage Steps

1. Identify the user and process involved
2. Check if this was an authorized admin action (change ticket, maintenance window)
3. Review the process execution chain for exploit indicators

## Containment

- Revoke the escalated privileges immediately
- Isolate the affected host
- Force password reset for the involved account

## Escalation

- Critical severity: escalate to incident response within the SLA window
- Engage forensics to determine the escalation vector
