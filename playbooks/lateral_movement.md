# Lateral Movement Response Playbook

**Rules:** DET-011 (RDP Lateral), DET-012 (SMB Lateral)
**MITRE:** T1021 — Lateral Movement / Remote Services
**Severity:** High

## Indicators

- Internal host initiating RDP or SMB connections to other internal hosts
- Especially suspicious from workstations to servers or across network segments

## Triage Steps

1. Verify if the source host's user normally accesses the destination
2. Check the source host for signs of compromise (malware, credential theft)
3. Review authentication logs on the destination for the connecting account

## Containment

- Isolate the source host from the network
- Reset credentials for the account used in the lateral connection
- Block the specific internal path at microsegmentation boundaries

## Escalation

- Escalate to incident response immediately
- Begin forensic investigation on both source and destination hosts
