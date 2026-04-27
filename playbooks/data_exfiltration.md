# Data Exfiltration Response Playbook

**Rules:** DET-009 (Large Transfer), DET-010 (DNS Tunneling)
**MITRE:** T1048 — Exfiltration / Alternative Protocol, T1071.004 — C2 / DNS
**Severity:** High

## Indicators

- Unusually large outbound data transfer to an external IP
- High volume of DNS queries to a single domain (potential DNS tunneling)

## Triage Steps

1. Identify the destination IP/domain and check against threat intel
2. Determine what data the source host has access to
3. Check if the transfer volume is normal for this host's role

## Containment

- Block outbound traffic to the suspicious destination
- If DNS tunneling, sinkhole the domain at the DNS resolver
- Isolate the source host

## Escalation

- Escalate to data loss prevention (DLP) team
- Begin forensic analysis to determine what data was sent
- Notify legal/compliance if sensitive data may have been exfiltrated
