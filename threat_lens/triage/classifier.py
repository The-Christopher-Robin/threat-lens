from threat_lens.models import Alert

SEVERITY_WEIGHT = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

TACTIC_WEIGHT = {
    "initial-access": 2,
    "execution": 3,
    "persistence": 3,
    "privilege-escalation": 4,
    "defense-evasion": 3,
    "credential-access": 4,
    "discovery": 1,
    "lateral-movement": 4,
    "collection": 2,
    "command-and-control": 4,
    "exfiltration": 5,
    "impact": 5,
}


def classify_alert(alert: Alert) -> Alert:
    """Score and potentially re-classify an alert based on combined signals."""
    base = SEVERITY_WEIGHT.get(alert.severity, 1)
    tactic_bonus = TACTIC_WEIGHT.get(alert.mitre_tactic, 1)
    enrichment_bonus = 2 if alert.enrichment.get("source_ip_known_bad") or alert.enrichment.get("dest_ip_known_bad") else 0

    score = base + tactic_bonus + enrichment_bonus
    event_count = len(alert.event_ids)
    if event_count > 5:
        score += 1

    if score >= 9:
        alert.severity = "critical"
    elif score >= 6:
        alert.severity = "high"
    elif score >= 4:
        alert.severity = "medium"
    elif score >= 2:
        alert.severity = "low"
    else:
        alert.severity = "info"

    return alert


def classify_batch(alerts):
    return [classify_alert(a) for a in alerts]


def prioritize(alerts):
    """Sort alerts by severity descending, then by timestamp."""
    return sorted(
        alerts,
        key=lambda a: (-SEVERITY_WEIGHT.get(a.severity, 0), a.timestamp),
    )
