# Brute Force Response Playbook

**Rules:** DET-001 (SSH), DET-002 (RDP), DET-005 (Login Spike)
**MITRE:** T1110 — Credential Access / Brute Force
**Severity:** High

## Indicators

- Multiple failed login attempts from a single source IP within a short window
- Targets SSH (port 22), RDP (port 3389), or other auth services

## Triage Steps

1. Confirm the source IP is external or unauthorized
2. Check if the account targeted is a service account, admin, or regular user
3. Verify whether any attempt succeeded after the failures
4. Look for the same source IP hitting other hosts (credential spraying)

## Containment

- Block the source IP at the perimeter firewall
- If any login succeeded, force password reset for the targeted account
- Enable MFA on the targeted service if not already active

## Escalation

- Escalate to SOC Tier 2 if a successful login followed the brute force
- Escalate to incident response if lateral movement is detected from the compromised account
