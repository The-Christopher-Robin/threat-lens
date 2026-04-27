# Insider Threat Response Playbook

**Rules:** DET-017 (Suspicious PowerShell), DET-018 (Data Staging), DET-021 (After-Hours)
**MITRE:** T1059.001 — Execution / PowerShell, T1074 — Collection / Data Staged
**Severity:** Medium — High

## Indicators

- PowerShell with encoded commands or download cradles
- Large archive creation in temp directories
- Legitimate user activity at unusual hours

## Triage Steps

1. Correlate the user's recent activity across all log sources
2. Check if the behavior matches their normal role and schedule
3. Review data access patterns for sensitive file or database access

## Containment

- Do not alert the user if an active insider investigation is underway
- Restrict the user's access to sensitive systems
- Increase monitoring on the account

## Escalation

- Engage HR and legal before taking containment actions on a user
- Coordinate with incident response for evidence preservation
