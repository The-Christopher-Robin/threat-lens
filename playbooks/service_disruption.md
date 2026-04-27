# Service Disruption Response Playbook

**Rules:** DET-019 (Service Stop)
**MITRE:** T1489 — Impact / Service Stop
**Severity:** Critical

## Indicators

- Security-critical service stopped unexpectedly (antivirus, EDR, logging agent)
- Service stop correlated with other suspicious activity on the host

## Triage Steps

1. Identify which service was stopped and by which user/process
2. Check if there is a change management ticket or maintenance window
3. Verify the service is not being disabled to facilitate further attack

## Containment

- Restart the stopped service immediately
- Isolate the host if the stop was unauthorized
- Enable service protection policies to prevent future unauthorized stops

## Escalation

- Escalate if the service stop was unauthorized and correlated with other alerts
- Begin investigation into how the attacker gained permission to stop services
