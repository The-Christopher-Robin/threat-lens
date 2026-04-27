# Defense Evasion Response Playbook

**Rules:** DET-014 (Log Cleared)
**MITRE:** T1070.001 — Defense Evasion / Clear Event Logs
**Severity:** Critical

## Indicators

- Security event logs cleared on a host
- Audit trail gaps for a specific time window

## Triage Steps

1. Identify who cleared the logs and from which host
2. Check for preceding suspicious activity before the log gap
3. Verify with the sysadmin team whether this was a planned maintenance action

## Containment

- Isolate the host immediately
- Preserve any remaining logs from centralized collection (SIEM)
- Enable enhanced logging and forwarding to prevent further gaps

## Escalation

- Always escalate log clearing events to incident response
- Treat as potential evidence destruction
