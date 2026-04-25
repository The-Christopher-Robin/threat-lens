import sqlite3
import json
from pathlib import Path
from datetime import datetime


class EventStore:
    def __init__(self, db_path="data/events.db"):
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(db_path)
        self.conn.row_factory = sqlite3.Row
        self._init_tables()

    def _init_tables(self):
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                source_ip TEXT,
                dest_ip TEXT,
                dest_port INTEGER,
                event_type TEXT,
                action TEXT,
                severity TEXT,
                hostname TEXT,
                username TEXT,
                protocol TEXT,
                bytes_sent INTEGER DEFAULT 0,
                bytes_received INTEGER DEFAULT 0,
                process TEXT,
                raw_message TEXT
            );

            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                event_ids TEXT,
                rule_name TEXT,
                rule_id TEXT,
                mitre_tactic TEXT,
                mitre_technique TEXT,
                severity TEXT,
                description TEXT,
                source_ip TEXT,
                dest_ip TEXT,
                timestamp TEXT,
                enrichment TEXT,
                status TEXT DEFAULT 'new'
            );

            CREATE TABLE IF NOT EXISTS vulnerabilities (
                vuln_id TEXT PRIMARY KEY,
                alert_id TEXT,
                vuln_type TEXT,
                affected_host TEXT,
                severity TEXT,
                status TEXT DEFAULT 'open',
                discovered TEXT,
                remediation_deadline TEXT,
                notes TEXT,
                FOREIGN KEY (alert_id) REFERENCES alerts(alert_id)
            );

            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp);
            CREATE INDEX IF NOT EXISTS idx_events_src ON events(source_ip);
            CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
            CREATE INDEX IF NOT EXISTS idx_vulns_status ON vulnerabilities(status);
        """)
        self.conn.commit()

    def insert_event(self, event):
        d = event.to_dict()
        self.conn.execute("""
            INSERT OR IGNORE INTO events
            (event_id, timestamp, source_ip, dest_ip, dest_port, event_type,
             action, severity, hostname, username, protocol, bytes_sent,
             bytes_received, process, raw_message)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            d["event_id"], d["timestamp"], d["source_ip"], d["dest_ip"],
            d["dest_port"], d["event_type"], d["action"], d["severity"],
            d["hostname"], d["username"], d["protocol"], d["bytes_sent"],
            d["bytes_received"], d["process"], d["raw_message"],
        ))

    def insert_events(self, events):
        for ev in events:
            self.insert_event(ev)
        self.conn.commit()

    def insert_alert(self, alert):
        d = alert.to_dict()
        self.conn.execute("""
            INSERT OR IGNORE INTO alerts
            (alert_id, event_ids, rule_name, rule_id, mitre_tactic,
             mitre_technique, severity, description, source_ip, dest_ip,
             timestamp, enrichment, status)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            d["alert_id"], json.dumps(d["event_ids"]), d["rule_name"],
            d["rule_id"], d["mitre_tactic"], d["mitre_technique"],
            d["severity"], d["description"], d["source_ip"], d["dest_ip"],
            d["timestamp"], json.dumps(d["enrichment"]), d["status"],
        ))
        self.conn.commit()

    def insert_vulnerability(self, vuln):
        d = vuln.to_dict()
        self.conn.execute("""
            INSERT OR IGNORE INTO vulnerabilities
            (vuln_id, alert_id, vuln_type, affected_host, severity, status,
             discovered, remediation_deadline, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            d["vuln_id"], d["alert_id"], d["vuln_type"], d["affected_host"],
            d["severity"], d["status"], d["discovered"],
            d["remediation_deadline"], d["notes"],
        ))
        self.conn.commit()

    def get_events(self, limit=1000):
        rows = self.conn.execute(
            "SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def get_alerts(self, status=None, severity=None):
        query = "SELECT * FROM alerts WHERE 1=1"
        params = []
        if status:
            query += " AND status = ?"
            params.append(status)
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        query += " ORDER BY timestamp DESC"
        rows = self.conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def get_vulnerabilities(self, status=None):
        query = "SELECT * FROM vulnerabilities WHERE 1=1"
        params = []
        if status:
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY discovered DESC"
        rows = self.conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def update_alert_status(self, alert_id, status):
        self.conn.execute(
            "UPDATE alerts SET status = ? WHERE alert_id = ?",
            (status, alert_id)
        )
        self.conn.commit()

    def update_vuln_status(self, vuln_id, status, notes=""):
        self.conn.execute(
            "UPDATE vulnerabilities SET status = ?, notes = ? WHERE vuln_id = ?",
            (status, notes, vuln_id)
        )
        self.conn.commit()

    def count_events(self):
        return self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def count_alerts_by_severity(self):
        rows = self.conn.execute(
            "SELECT severity, COUNT(*) as cnt FROM alerts GROUP BY severity"
        ).fetchall()
        return {r["severity"]: r["cnt"] for r in rows}

    def count_alerts_by_tactic(self):
        rows = self.conn.execute(
            "SELECT mitre_tactic, COUNT(*) as cnt FROM alerts GROUP BY mitre_tactic"
        ).fetchall()
        return {r["mitre_tactic"]: r["cnt"] for r in rows}

    def close(self):
        self.conn.close()
