"""
SPL query builder for running threat hunting searches against Splunk.

When Splunk is configured, these queries are sent via the REST API.
In local mode the query strings are logged for reference but analysis
runs against the SQLite store instead.
"""

from pathlib import Path
import json
import yaml


def load_spl_file(spl_path):
    """Read a .spl file and return the raw query string."""
    with open(spl_path, "r") as f:
        return f.read().strip()


def build_brute_force_query(index="threat_lens", threshold=5, window="5m"):
    return (
        f'search index={index} action="denied" dest_port IN (22, 3389) '
        f'| bin _time span={window} '
        f'| stats count by _time, src_ip, dest_port '
        f'| where count >= {threshold} '
        f'| sort -count'
    )


def build_exfil_query(index="threat_lens", bytes_threshold=50000000):
    return (
        f'search index={index} event_type="firewall" action="allowed" '
        f'| where bytes_sent > {bytes_threshold} '
        f'| stats sum(bytes_sent) as total_bytes by src_ip, dst_ip '
        f'| sort -total_bytes'
    )


def build_lateral_movement_query(index="threat_lens"):
    return (
        f'search index={index} dest_port IN (3389, 445, 5985) '
        f'action="allowed" src_ip="10.*" OR src_ip="192.168.*" '
        f'| stats count values(dest_port) as ports by src_ip, dst_ip '
        f'| where count > 1 '
        f'| sort -count'
    )


def build_timeline_query(index="threat_lens", src_ip=None):
    base = f'search index={index}'
    if src_ip:
        base += f' src_ip="{src_ip}"'
    return (
        f'{base} '
        f'| sort _time '
        f'| table _time, src_ip, dst_ip, dest_port, action, event_type, severity'
    )


def build_anomaly_baseline_query(index="threat_lens", span="1h"):
    return (
        f'search index={index} '
        f'| bin _time span={span} '
        f'| stats count as event_count, dc(src_ip) as unique_sources, '
        f'dc(dest_port) as unique_ports, sum(bytes_sent) as total_bytes by _time '
        f'| eventstats avg(event_count) as avg_events, stdev(event_count) as std_events '
        f'| eval zscore=(event_count - avg_events) / std_events '
        f'| where zscore > 2'
    )


def get_all_hunting_queries(index="threat_lens"):
    """Return a dict of named SPL queries for threat hunting."""
    return {
        "brute_force": build_brute_force_query(index),
        "data_exfiltration": build_exfil_query(index),
        "lateral_movement": build_lateral_movement_query(index),
        "anomaly_baseline": build_anomaly_baseline_query(index),
    }


class SplunkForwarder:
    """Forward events to Splunk via HEC (HTTP Event Collector).

    In demo mode (no Splunk running), events are written to a local
    JSON file so the pipeline can still be tested end-to-end.
    """

    def __init__(self, config=None):
        self.enabled = False
        self.hec_url = ""
        self.hec_token = ""
        self.index = "threat_lens"

        if config:
            self.enabled = config.get("enabled", False)
            host = config.get("host", "localhost")
            port = config.get("hec_port", 8088)
            self.hec_url = f"https://{host}:{port}/services/collector/event"
            self.hec_token = config.get("hec_token", "")
            self.index = config.get("index", "threat_lens")

    def forward(self, events, output_path="data/splunk_events.json"):
        """Send events to Splunk HEC or write to local file as fallback."""
        if self.enabled and self.hec_token:
            return self._send_hec(events)

        # local fallback
        records = []
        for ev in events:
            records.append({
                "index": self.index,
                "event": ev.to_dict(),
            })
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, "w") as f:
            json.dump(records, f, indent=2)
        return len(records)

    def _send_hec(self, events):
        import requests
        headers = {"Authorization": f"Splunk {self.hec_token}"}
        sent = 0
        for ev in events:
            payload = {"index": self.index, "event": ev.to_dict()}
            try:
                resp = requests.post(
                    self.hec_url, json=payload, headers=headers, verify=False, timeout=5
                )
                if resp.status_code == 200:
                    sent += 1
            except requests.RequestException:
                continue
        return sent
