# Port Scanning Response Playbook

**Rules:** DET-003 (Port Scan), DET-004 (Service Enumeration), DET-008 (FW Drop Spike)
**MITRE:** T1046 — Discovery / Network Service Scanning
**Severity:** Medium

## Indicators

- Single IP probing many ports on one or more hosts
- Burst of firewall deny/drop events from one source

## Triage Steps

1. Determine if the source is internal (misconfigured scanner?) or external
2. Check if the scan is part of an authorized pentest or vulnerability scan
3. Look for follow-up connection attempts to discovered open ports

## Containment

- Rate-limit or block the source at the firewall
- If internal, isolate the host and investigate for compromise

## Escalation

- Escalate if the scan is followed by exploitation attempts
- Notify the vulnerability management team to verify exposed services
