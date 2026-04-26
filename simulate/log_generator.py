"""
Generate realistic simulated security logs for testing the detection pipeline.
Produces a mix of benign traffic and attack scenarios that trigger the
detection rules.
"""

import json
import random
from datetime import datetime, timedelta
from pathlib import Path

INTERNAL_IPS = [
    "10.0.1.10", "10.0.1.25", "10.0.1.50", "10.0.1.80",
    "10.0.2.15", "10.0.2.30", "192.168.1.100", "192.168.1.200",
]
EXTERNAL_IPS = [
    "45.33.32.156", "104.16.132.229", "8.8.8.8", "1.1.1.1",
    "91.234.56.78", "185.220.101.33",
]
MALICIOUS_IPS = ["203.0.113.50", "198.51.100.23", "203.0.113.99"]
HOSTNAMES = [
    "web-prod-01", "db-prod-01", "app-srv-02", "jump-box-01",
    "dev-workstation-03", "mail-gw-01", "dc-01", "file-srv-01",
]
USERS = ["jdoe", "asmith", "bwilson", "mchen", "admin", "svc-backup", "root"]
PROCESSES = [
    "sshd", "httpd", "nginx", "sqlservr", "crond",
    "systemd", "dockerd", "kubelet",
]


def _ts(base, offset_minutes):
    return base + timedelta(minutes=offset_minutes)


def generate_syslog_events(base_time, count=20):
    events = []
    for i in range(count):
        ts = _ts(base_time, random.randint(0, 120))
        host = random.choice(HOSTNAMES)
        proc = random.choice(PROCESSES)
        src = random.choice(INTERNAL_IPS + EXTERNAL_IPS)
        dst = random.choice(INTERNAL_IPS)
        user = random.choice(USERS)
        port = random.choice([22, 80, 443, 3389, 8080])

        if random.random() < 0.3:
            action = "Failed"
            severity = random.choice([32, 33, 34])  # auth failures
            msg = f"Failed password for {user} from {src} port {port} ssh2"
        else:
            action = "Accepted"
            severity = random.choice([38, 86])
            msg = f"Accepted publickey for {user} from {src} port {port} ssh2"

        line = f"<{severity}>{ts.strftime('%b %d %H:%M:%S')} {host} {proc}[{random.randint(1000,9999)}]: {msg}"
        events.append(line)

    return events


def generate_firewall_events(base_time, count=20):
    events = []
    for i in range(count):
        ts = _ts(base_time, random.randint(0, 120))
        src = random.choice(INTERNAL_IPS + EXTERNAL_IPS + MALICIOUS_IPS)
        dst = random.choice(INTERNAL_IPS)
        port = random.choice([22, 53, 80, 443, 445, 3389, 8080, 8443, 9090])
        proto = random.choice(["tcp", "udp"])
        action = random.choice(["allowed", "blocked", "blocked", "allowed", "allowed"])
        sent = random.randint(100, 80000000) if action == "allowed" else 0
        recv = random.randint(100, 5000000) if action == "allowed" else 0

        events.append({
            "timestamp": ts.isoformat(),
            "log_type": "firewall",
            "event_type": "firewall",
            "src_ip": src,
            "dst_ip": dst,
            "dst_port": port,
            "protocol": proto,
            "action": action,
            "bytes_sent": sent,
            "bytes_received": recv,
            "severity": "info",
            "hostname": random.choice(HOSTNAMES),
        })

    return events


def generate_endpoint_events(base_time, count=15):
    events = []

    attack_scenarios = [
        {"action": "account_created", "process": "net.exe", "user": "backdoor_admin",
         "severity": "high"},
        {"action": "privilege_escalation", "process": "exploit.exe", "user": "jdoe",
         "severity": "critical"},
        {"action": "log_cleared", "process": "wevtutil.exe", "user": "admin",
         "severity": "critical"},
        {"action": "service_stopped", "process": "sc.exe", "user": "admin",
         "severity": "high"},
        {"action": "observed", "process": "mimikatz.exe", "user": "asmith",
         "severity": "critical"},
        {"action": "observed", "process": "powershell.exe -enc base64payload", "user": "bwilson",
         "severity": "high"},
        {"action": "observed", "process": "7z.exe a archive.7z C:\\sensitive", "user": "mchen",
         "severity": "medium"},
    ]

    for scenario in attack_scenarios:
        ts = _ts(base_time, random.randint(5, 100))
        host = random.choice(HOSTNAMES)
        events.append({
            "timestamp": ts.isoformat(),
            "log_type": "endpoint",
            "event_type": "endpoint",
            "hostname": host,
            "username": scenario["user"],
            "process": scenario["process"],
            "action": scenario["action"],
            "severity": scenario["severity"],
            "src_ip": random.choice(INTERNAL_IPS),
            "dst_ip": host,
            "dst_port": 0,
        })

    # pad with benign endpoint noise
    benign_procs = ["chrome.exe", "outlook.exe", "code.exe", "explorer.exe", "svchost.exe"]
    for _ in range(count - len(attack_scenarios)):
        ts = _ts(base_time, random.randint(0, 120))
        events.append({
            "timestamp": ts.isoformat(),
            "log_type": "endpoint",
            "event_type": "endpoint",
            "hostname": random.choice(HOSTNAMES),
            "username": random.choice(USERS),
            "process": random.choice(benign_procs),
            "action": "observed",
            "severity": "info",
            "src_ip": random.choice(INTERNAL_IPS),
            "dst_ip": random.choice(INTERNAL_IPS),
            "dst_port": 0,
        })

    return events


def generate_brute_force_scenario(base_time):
    """Generate a focused brute force attack from a single external IP."""
    attacker = random.choice(MALICIOUS_IPS)
    target = random.choice(INTERNAL_IPS)
    events = []
    for i in range(8):
        ts = _ts(base_time, i)
        line = (
            f"<34>{ts.strftime('%b %d %H:%M:%S')} {random.choice(HOSTNAMES)} "
            f"sshd[{random.randint(2000,3000)}]: Failed password for "
            f"{random.choice(USERS)} from {attacker} port 22 ssh2"
        )
        events.append(line)
    return events


def generate_port_scan_scenario(base_time):
    """Generate a port scan from one IP hitting many ports."""
    scanner = random.choice(EXTERNAL_IPS)
    target = random.choice(INTERNAL_IPS)
    events = []
    ports = random.sample(range(1, 1024), 15)
    for i, port in enumerate(ports):
        ts = _ts(base_time, i * 0.2)
        events.append({
            "timestamp": ts.isoformat(),
            "log_type": "firewall",
            "event_type": "firewall",
            "src_ip": scanner,
            "dst_ip": target,
            "dst_port": port,
            "protocol": "tcp",
            "action": "blocked",
            "bytes_sent": 0,
            "bytes_received": 0,
            "severity": "info",
            "hostname": "fw-edge-01",
        })
    return events


def generate_all(output_dir="data/raw", seed=42):
    """Generate the full set of simulated logs and write them to files."""
    random.seed(seed)
    Path(output_dir).mkdir(parents=True, exist_ok=True)
    base = datetime(2026, 4, 22, 14, 0, 0)

    # syslog
    syslog_lines = generate_syslog_events(base, count=20)
    syslog_lines.extend(generate_brute_force_scenario(_ts(base, 30)))
    syslog_path = Path(output_dir) / "syslog_sample.log"
    syslog_path.write_text("\n".join(syslog_lines), encoding="utf-8")

    # firewall
    fw_events = generate_firewall_events(base, count=20)
    scan_events = generate_port_scan_scenario(_ts(base, 45))
    fw_events.extend(scan_events)
    fw_path = Path(output_dir) / "firewall_events.json"
    fw_path.write_text(json.dumps(fw_events, indent=2), encoding="utf-8")

    # endpoint
    ep_events = generate_endpoint_events(base, count=15)
    ep_path = Path(output_dir) / "endpoint_events.json"
    ep_path.write_text(json.dumps(ep_events, indent=2), encoding="utf-8")

    total = len(syslog_lines) + len(fw_events) + len(ep_events)
    print(f"Generated {total} events across 3 log files in {output_dir}/")
    print(f"  syslog:   {len(syslog_lines)} events")
    print(f"  firewall: {len(fw_events)} events")
    print(f"  endpoint: {len(ep_events)} events")
    return total


if __name__ == "__main__":
    generate_all()
