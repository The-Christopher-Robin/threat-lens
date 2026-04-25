import re
import json
from datetime import datetime
from threat_lens.models import Event


SYSLOG_PATTERN = re.compile(
    r"<(\d+)>(\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)"
)

CEF_PATTERN = re.compile(
    r"CEF:\d+\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)"
)


def parse_syslog(line, year=None):
    """Parse a BSD-style syslog line into an Event."""
    if year is None:
        year = datetime.utcnow().year

    m = SYSLOG_PATTERN.match(line.strip())
    if not m:
        return None

    priority = int(m.group(1))
    ts_str = m.group(2)
    hostname = m.group(3)
    process = m.group(4)
    message = m.group(6)

    severity = _priority_to_severity(priority)

    try:
        ts = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
    except ValueError:
        ts = datetime.utcnow()

    src_ip, dst_ip, dst_port, action, username = _extract_fields_from_message(message)

    return Event(
        timestamp=ts,
        source_ip=src_ip,
        dest_ip=dst_ip,
        dest_port=dst_port,
        event_type="syslog",
        action=action,
        severity=severity,
        raw_message=line.strip(),
        hostname=hostname,
        username=username,
        process=process,
    )


def parse_json_log(data):
    """Parse a JSON-formatted log entry."""
    if isinstance(data, str):
        try:
            data = json.loads(data)
        except json.JSONDecodeError:
            return None

    ts_str = data.get("timestamp", data.get("@timestamp", ""))
    try:
        ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00").replace("+00:00", ""))
    except (ValueError, AttributeError):
        ts = datetime.utcnow()

    return Event(
        timestamp=ts,
        source_ip=data.get("src_ip", data.get("source_ip", "")),
        dest_ip=data.get("dst_ip", data.get("dest_ip", "")),
        dest_port=int(data.get("dst_port", data.get("dest_port", 0))),
        event_type=data.get("log_type", data.get("event_type", "json")),
        action=data.get("action", ""),
        severity=data.get("severity", "info"),
        raw_message=json.dumps(data),
        hostname=data.get("hostname", ""),
        username=data.get("username", data.get("user", "")),
        protocol=data.get("protocol", "tcp"),
        bytes_sent=int(data.get("bytes_sent", 0)),
        bytes_received=int(data.get("bytes_received", 0)),
        process=data.get("process", ""),
    )


def parse_cef(line):
    """Parse a CEF-formatted log line."""
    m = CEF_PATTERN.match(line.strip())
    if not m:
        return None

    vendor = m.group(1)
    product = m.group(2)
    version = m.group(3)
    sig_id = m.group(4)
    name = m.group(5)
    severity_str = m.group(6)
    extensions = m.group(7)

    ext = _parse_cef_extensions(extensions)

    sev_map = {"0": "info", "1": "info", "2": "info", "3": "low",
               "4": "low", "5": "medium", "6": "medium", "7": "high",
               "8": "high", "9": "critical", "10": "critical"}
    severity = sev_map.get(severity_str, "medium")

    ts_str = ext.get("rt", ext.get("end", ""))
    try:
        ts = datetime.fromisoformat(ts_str)
    except (ValueError, AttributeError):
        ts = datetime.utcnow()

    return Event(
        timestamp=ts,
        source_ip=ext.get("src", ""),
        dest_ip=ext.get("dst", ""),
        dest_port=int(ext.get("dpt", 0)),
        event_type="cef",
        action=ext.get("act", name),
        severity=severity,
        raw_message=line.strip(),
        hostname=ext.get("dhost", ext.get("shost", "")),
        username=ext.get("duser", ext.get("suser", "")),
        protocol=ext.get("proto", "tcp"),
        bytes_sent=int(ext.get("out", 0)),
        bytes_received=int(ext.get("in", 0)),
        process=ext.get("sproc", ""),
    )


def parse_log_file(filepath):
    """Auto-detect format and parse a log file into events."""
    events = []
    with open(filepath, "r", encoding="utf-8", errors="replace") as f:
        content = f.read().strip()

    # try JSON array first
    if content.startswith("["):
        try:
            records = json.loads(content)
            for rec in records:
                ev = parse_json_log(rec)
                if ev:
                    events.append(ev)
            return events
        except json.JSONDecodeError:
            pass

    # line by line
    for line in content.splitlines():
        line = line.strip()
        if not line:
            continue

        if line.startswith("{"):
            ev = parse_json_log(line)
        elif line.startswith("CEF:"):
            ev = parse_cef(line)
        elif line.startswith("<"):
            ev = parse_syslog(line)
        else:
            ev = None

        if ev:
            events.append(ev)

    return events


def _priority_to_severity(priority):
    # syslog severity = priority % 8
    sev = priority % 8
    if sev <= 2:
        return "critical"
    elif sev == 3:
        return "high"
    elif sev == 4:
        return "medium"
    elif sev <= 5:
        return "low"
    return "info"


def _extract_fields_from_message(msg):
    """Best-effort field extraction from free-text syslog messages."""
    src_ip = ""
    dst_ip = ""
    dst_port = 0
    action = ""
    username = ""

    ip_pattern = re.compile(r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})")
    ips = ip_pattern.findall(msg)
    if len(ips) >= 2:
        src_ip, dst_ip = ips[0], ips[1]
    elif len(ips) == 1:
        src_ip = ips[0]

    port_match = re.search(r"port[:\s]+(\d+)", msg, re.IGNORECASE)
    if port_match:
        dst_port = int(port_match.group(1))

    user_match = re.search(r"(?:user[:\s]+|for\s+)(\S+?)(?:\s+from|\s*$)", msg, re.IGNORECASE)
    if user_match:
        username = user_match.group(1)

    lower = msg.lower()
    if "failed" in lower or "denied" in lower or "reject" in lower:
        action = "denied"
    elif "accept" in lower or "success" in lower or "allow" in lower:
        action = "allowed"
    elif "drop" in lower or "block" in lower:
        action = "blocked"
    else:
        action = "observed"

    return src_ip, dst_ip, dst_port, action, username


def _parse_cef_extensions(ext_str):
    """Parse CEF key=value extension pairs."""
    result = {}
    parts = re.findall(r"(\w+)=((?:[^ =]| (?!\w+=))*)", ext_str)
    for k, v in parts:
        result[k] = v.strip()
    return result
