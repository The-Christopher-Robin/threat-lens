# Credential Access Response Playbook

**Rules:** DET-013 (Credential Dumping)
**MITRE:** T1003 — Credential Access / OS Credential Dumping
**Severity:** Critical

## Indicators

- Known credential dumping tools detected (mimikatz, procdump on lsass, etc.)
- Unusual access to LSASS process memory

## Triage Steps

1. Confirm the detection is not a false positive (legitimate admin tool usage)
2. Identify all accounts whose credentials may have been captured
3. Check for subsequent authentication using the compromised credentials

## Containment

- Isolate the host running the credential dumping tool
- Reset passwords for all accounts that were logged in on the affected host
- Revoke Kerberos tickets if applicable

## Escalation

- Immediate escalation to incident response
- Begin credential compromise assessment across the domain
