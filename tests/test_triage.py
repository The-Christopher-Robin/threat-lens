from datetime import datetime
from threat_lens.models import Alert
from threat_lens.triage.classifier import classify_alert, prioritize
from threat_lens.triage.tracker import create_vulnerability, should_track, track_alerts


def _make_alert(**overrides):
    defaults = dict(
        event_ids=["e1"],
        rule_name="Test Rule",
        rule_id="TEST-001",
        mitre_tactic="discovery",
        mitre_technique="T1046",
        severity="medium",
        description="test alert",
        source_ip="10.0.1.50",
        dest_ip="10.0.2.15",
        timestamp=datetime(2026, 4, 22, 14, 30, 0),
    )
    defaults.update(overrides)
    return Alert(**defaults)


def test_classify_bumps_severity_for_known_bad():
    alert = _make_alert(severity="low", mitre_tactic="command-and-control")
    alert.enrichment = {"source_ip_known_bad": True}
    classified = classify_alert(alert)
    assert classified.severity in ("high", "critical")


def test_classify_keeps_low_for_benign():
    alert = _make_alert(severity="info", mitre_tactic="discovery")
    classified = classify_alert(alert)
    assert classified.severity in ("info", "low", "medium")


def test_prioritize_sorts_by_severity():
    alerts = [
        _make_alert(severity="low", alert_id="a1"),
        _make_alert(severity="critical", alert_id="a2"),
        _make_alert(severity="medium", alert_id="a3"),
    ]
    ordered = prioritize(alerts)
    assert ordered[0].alert_id == "a2"
    assert ordered[-1].alert_id == "a1"


def test_should_track_medium_and_above():
    assert should_track(_make_alert(severity="critical")) is True
    assert should_track(_make_alert(severity="high")) is True
    assert should_track(_make_alert(severity="medium")) is True
    assert should_track(_make_alert(severity="low")) is False
    assert should_track(_make_alert(severity="info")) is False


def test_create_vulnerability():
    alert = _make_alert(severity="high")
    vuln = create_vulnerability(alert)
    assert vuln.severity == "high"
    assert vuln.status == "open"
    assert vuln.affected_host == alert.dest_ip
    assert vuln.remediation_deadline is not None


def test_track_alerts_filters():
    alerts = [
        _make_alert(severity="critical", alert_id="c1"),
        _make_alert(severity="low", alert_id="l1"),
        _make_alert(severity="high", alert_id="h1"),
        _make_alert(severity="info", alert_id="i1"),
    ]
    vulns = track_alerts(alerts)
    assert len(vulns) == 2
    tracked_ids = {v.alert_id for v in vulns}
    assert "c1" in tracked_ids
    assert "h1" in tracked_ids


def test_db_round_trip(tmp_db, sample_event, sample_alert):
    tmp_db.insert_events([sample_event])
    assert tmp_db.count_events() == 1

    tmp_db.insert_alert(sample_alert)
    alerts = tmp_db.get_alerts()
    assert len(alerts) == 1
    assert alerts[0]["rule_name"] == "SSH Brute Force"

    tmp_db.update_alert_status(sample_alert.alert_id, "resolved")
    resolved = tmp_db.get_alerts(status="resolved")
    assert len(resolved) == 1
