import pytest
import tempfile
import os
from datetime import datetime
from threat_lens.models import Event, Alert
from threat_lens.db import EventStore


@pytest.fixture
def sample_event():
    return Event(
        timestamp=datetime(2026, 4, 22, 14, 30, 0),
        source_ip="10.0.1.50",
        dest_ip="10.0.2.15",
        dest_port=22,
        event_type="syslog",
        action="denied",
        severity="medium",
        raw_message="Failed password for jdoe from 10.0.1.50 port 22 ssh2",
        hostname="web-prod-01",
        username="jdoe",
    )


@pytest.fixture
def sample_alert():
    return Alert(
        event_ids=["abc123"],
        rule_name="SSH Brute Force",
        rule_id="DET-001",
        mitre_tactic="credential-access",
        mitre_technique="T1110",
        severity="high",
        description="Multiple failed SSH logins",
        source_ip="10.0.1.50",
        dest_ip="10.0.2.15",
        timestamp=datetime(2026, 4, 22, 14, 30, 0),
    )


@pytest.fixture
def tmp_db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    store = EventStore(path)
    yield store
    store.close()
    os.unlink(path)
