import json
import tempfile
import os
from threat_lens.ingest.parser import parse_syslog, parse_json_log, parse_cef, parse_log_file


def test_parse_syslog_failed_login():
    line = "<34>Apr 22 14:30:00 web-prod-01 sshd[1234]: Failed password for jdoe from 10.0.1.50 port 22 ssh2"
    ev = parse_syslog(line, year=2026)
    assert ev is not None
    assert ev.hostname == "web-prod-01"
    assert ev.source_ip == "10.0.1.50"
    assert ev.action == "denied"
    assert ev.event_type == "syslog"


def test_parse_syslog_accepted():
    line = "<86>Apr 22 15:00:00 db-prod-01 sshd[5678]: Accepted publickey for admin from 10.0.2.30 port 22 ssh2"
    ev = parse_syslog(line, year=2026)
    assert ev is not None
    assert ev.action == "allowed"
    assert ev.username == "admin"


def test_parse_syslog_bad_line():
    assert parse_syslog("this is not a syslog line") is None


def test_parse_json_log():
    data = {
        "timestamp": "2026-04-22T14:30:00",
        "src_ip": "10.0.1.10",
        "dst_ip": "10.0.2.15",
        "dst_port": 443,
        "event_type": "firewall",
        "action": "allowed",
        "severity": "info",
        "protocol": "tcp",
        "bytes_sent": 5000,
    }
    ev = parse_json_log(data)
    assert ev is not None
    assert ev.source_ip == "10.0.1.10"
    assert ev.dest_port == 443
    assert ev.bytes_sent == 5000


def test_parse_json_string():
    data = json.dumps({
        "timestamp": "2026-04-22T16:00:00",
        "src_ip": "192.168.1.100",
        "dst_ip": "10.0.1.25",
        "dst_port": 80,
        "action": "blocked",
        "severity": "medium",
    })
    ev = parse_json_log(data)
    assert ev is not None
    assert ev.action == "blocked"


def test_parse_json_bad_data():
    assert parse_json_log("not json at all") is None


def test_parse_cef():
    line = (
        "CEF:0|SecurityVendor|Firewall|1.0|100|Connection Blocked|7|"
        "src=10.0.1.10 dst=10.0.2.15 dpt=445 act=blocked rt=2026-04-22T14:30:00"
    )
    ev = parse_cef(line)
    assert ev is not None
    assert ev.source_ip == "10.0.1.10"
    assert ev.dest_port == 445
    assert ev.severity == "high"


def test_parse_log_file_mixed():
    syslog_line = "<34>Apr 22 14:00:00 host1 sshd[100]: Failed password for user1 from 1.2.3.4 port 22 ssh2"
    json_line = json.dumps({
        "timestamp": "2026-04-22T14:05:00",
        "src_ip": "5.6.7.8",
        "dst_ip": "10.0.1.10",
        "dst_port": 80,
        "event_type": "firewall",
        "action": "allowed",
        "severity": "info",
    })

    fd, path = tempfile.mkstemp(suffix=".log")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(syslog_line + "\n")
            f.write(json_line + "\n")

        events = parse_log_file(path)
        assert len(events) == 2
        assert events[0].event_type == "syslog"
        assert events[1].source_ip == "5.6.7.8"
    finally:
        os.unlink(path)
