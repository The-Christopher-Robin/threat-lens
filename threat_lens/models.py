from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
import uuid


def _short_id():
    return uuid.uuid4().hex[:8]


@dataclass
class Event:
    timestamp: datetime
    source_ip: str
    dest_ip: str
    dest_port: int
    event_type: str
    action: str
    severity: str
    raw_message: str
    hostname: str = ""
    username: str = ""
    protocol: str = "tcp"
    bytes_sent: int = 0
    bytes_received: int = 0
    process: str = ""
    event_id: str = field(default_factory=_short_id)

    def to_dict(self):
        return {
            "event_id": self.event_id,
            "timestamp": self.timestamp.isoformat(),
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "dest_port": self.dest_port,
            "event_type": self.event_type,
            "action": self.action,
            "severity": self.severity,
            "hostname": self.hostname,
            "username": self.username,
            "protocol": self.protocol,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "process": self.process,
            "raw_message": self.raw_message,
        }


@dataclass
class Alert:
    event_ids: list
    rule_name: str
    rule_id: str
    mitre_tactic: str
    mitre_technique: str
    severity: str
    description: str
    source_ip: str
    dest_ip: str
    timestamp: datetime
    enrichment: dict = field(default_factory=dict)
    status: str = "new"
    alert_id: str = field(default_factory=_short_id)

    def to_dict(self):
        return {
            "alert_id": self.alert_id,
            "event_ids": self.event_ids,
            "rule_name": self.rule_name,
            "rule_id": self.rule_id,
            "mitre_tactic": self.mitre_tactic,
            "mitre_technique": self.mitre_technique,
            "severity": self.severity,
            "description": self.description,
            "source_ip": self.source_ip,
            "dest_ip": self.dest_ip,
            "timestamp": self.timestamp.isoformat(),
            "enrichment": self.enrichment,
            "status": self.status,
        }


@dataclass
class Vulnerability:
    alert_id: str
    vuln_type: str
    affected_host: str
    severity: str
    status: str = "open"
    discovered: datetime = field(default_factory=datetime.utcnow)
    remediation_deadline: Optional[datetime] = None
    notes: str = ""
    vuln_id: str = field(default_factory=_short_id)

    def to_dict(self):
        return {
            "vuln_id": self.vuln_id,
            "alert_id": self.alert_id,
            "vuln_type": self.vuln_type,
            "affected_host": self.affected_host,
            "severity": self.severity,
            "status": self.status,
            "discovered": self.discovered.isoformat(),
            "remediation_deadline": self.remediation_deadline.isoformat() if self.remediation_deadline else None,
            "notes": self.notes,
        }
