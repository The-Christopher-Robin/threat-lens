from datetime import datetime, timedelta
from threat_lens.models import Alert, Vulnerability

SLA_HOURS = {
    "critical": 4,
    "high": 24,
    "medium": 72,
    "low": 168,
}


def create_vulnerability(alert: Alert) -> Vulnerability:
    """Convert a triaged alert into a tracked vulnerability entry."""
    sla = SLA_HOURS.get(alert.severity, 168)
    deadline = alert.timestamp + timedelta(hours=sla)

    return Vulnerability(
        alert_id=alert.alert_id,
        vuln_type=alert.rule_name,
        affected_host=alert.dest_ip or alert.source_ip,
        severity=alert.severity,
        status="open",
        discovered=alert.timestamp,
        remediation_deadline=deadline,
        notes=alert.description,
    )


def should_track(alert: Alert) -> bool:
    """Only track alerts at medium severity or above as vulnerabilities."""
    return alert.severity in ("medium", "high", "critical")


def track_alerts(alerts):
    """Create vulnerability entries for qualifying alerts."""
    vulns = []
    for alert in alerts:
        if should_track(alert):
            vulns.append(create_vulnerability(alert))
    return vulns
