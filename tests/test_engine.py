import os
from datetime import datetime, timedelta
from threat_lens.models import Event
from threat_lens.detect.engine import DetectionEngine


RULES_DIR = os.path.join(os.path.dirname(__file__), "..", "threat_lens", "detect", "rules")


def _make_event(**overrides):
    defaults = dict(
        timestamp=datetime(2026, 4, 22, 14, 30, 0),
        source_ip="10.0.1.50",
        dest_ip="10.0.2.15",
        dest_port=22,
        event_type="syslog",
        action="denied",
        severity="medium",
        raw_message="test event",
        hostname="test-host",
        username="tester",
    )
    defaults.update(overrides)
    return Event(**defaults)


def test_engine_loads_rules():
    engine = DetectionEngine(RULES_DIR)
    assert engine.get_rule_count() >= 20


def test_ssh_brute_force_triggers():
    engine = DetectionEngine(RULES_DIR)
    base = datetime(2026, 4, 22, 14, 0, 0)
    events = [
        _make_event(
            timestamp=base + timedelta(minutes=i),
            source_ip="10.0.1.50",
            dest_port=22,
            action="denied",
            event_type="syslog",
            event_id=f"bf-{i}",
        )
        for i in range(8)
    ]
    alerts = engine.run(events)
    brute_alerts = [a for a in alerts if a.rule_id == "DET-001"]
    assert len(brute_alerts) >= 1


def test_no_false_positive_on_normal_traffic():
    engine = DetectionEngine(RULES_DIR)
    events = [
        _make_event(
            dest_port=443,
            action="allowed",
            event_type="firewall",
            bytes_sent=1000,
            process="chrome.exe",
            event_id=f"normal-{i}",
        )
        for i in range(3)
    ]
    alerts = engine.run(events)
    critical = [a for a in alerts if a.severity == "critical"]
    assert len(critical) == 0


def test_credential_dump_detection():
    engine = DetectionEngine(RULES_DIR)
    events = [
        _make_event(
            event_type="endpoint",
            process="mimikatz.exe",
            action="observed",
            event_id="cred-1",
        )
    ]
    alerts = engine.run(events)
    cred_alerts = [a for a in alerts if a.rule_id == "DET-013"]
    assert len(cred_alerts) == 1
    assert cred_alerts[0].severity == "critical"


def test_log_cleared_detection():
    engine = DetectionEngine(RULES_DIR)
    events = [
        _make_event(
            event_type="endpoint",
            action="log_cleared",
            process="wevtutil.exe",
            event_id="logclr-1",
        )
    ]
    alerts = engine.run(events)
    log_alerts = [a for a in alerts if a.rule_id == "DET-014"]
    assert len(log_alerts) == 1


def test_large_outbound_transfer():
    engine = DetectionEngine(RULES_DIR)
    events = [
        _make_event(
            event_type="firewall",
            action="allowed",
            bytes_sent=80000000,
            dest_port=443,
            event_id="exfil-1",
        )
    ]
    alerts = engine.run(events)
    exfil = [a for a in alerts if a.rule_id == "DET-009"]
    assert len(exfil) == 1


def test_rules_have_mitre_mapping():
    engine = DetectionEngine(RULES_DIR)
    for rule in engine.rules:
        assert rule.get("mitre_tactic"), f"Rule {rule['id']} missing mitre_tactic"
        assert rule.get("mitre_technique"), f"Rule {rule['id']} missing mitre_technique"
