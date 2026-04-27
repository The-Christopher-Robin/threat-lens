# ThreatLens

Security telemetry ingestion and automated threat detection pipeline. Parses syslog, firewall, and endpoint logs, runs YAML-based detection rules mapped to MITRE ATT&CK, enriches alerts with threat intelligence feeds, triages by severity, tracks vulnerabilities, and generates incident documentation.

## Tech Stack

- **Python 3.10+** — core pipeline, detection engine, log parsing
- **Bash** — helper scripts for log generation and pipeline execution
- **Splunk SPL** — threat hunting queries (works standalone or with a live Splunk instance)
- **Streamlit** — interactive threat modeling and alert dashboard
- **SQLite** — local event and alert storage
- **Docker** — containerized deployment

## Quick Start

```bash
# install dependencies
pip install -r requirements.txt

# generate sample logs and run the full pipeline
python run_pipeline.py

# launch the dashboard
streamlit run dashboard/app.py
```

## Architecture

```
raw logs (syslog/json/cef)
    |
    v
[Parser + Normalizer] --> SQLite event store
    |
    v
[Detection Engine] -- 22 YAML rules mapped to MITRE ATT&CK
    |
    v
[Threat Intel Enrichment] -- known-bad IP/domain feeds
    |
    v
[Triage + Classification] -- severity scoring, SLA deadlines
    |
    v
[Vulnerability Tracker] + [Incident Reports (markdown)]
    |
    v
[Streamlit Dashboard] -- overview, alerts, vuln tracker, MITRE heatmap, SPL queries
```

The pipeline also forwards events to Splunk via HEC when configured (see `config/settings.yaml`). Without Splunk, everything runs locally against SQLite.

## Detection Rules

22 rules covering 12 MITRE ATT&CK tactics:

| Rule | Tactic | Severity |
|------|--------|----------|
| SSH Brute Force | Credential Access | High |
| RDP Brute Force | Credential Access | High |
| Port Scan | Discovery | Medium |
| Service Enumeration | Discovery | Medium |
| Failed Login Spike | Credential Access | High |
| Account Creation | Persistence | High |
| Privilege Escalation | Privilege Escalation | Critical |
| Firewall Drop Spike | Discovery | Medium |
| Large Outbound Transfer | Exfiltration | High |
| DNS Tunneling | Command and Control | High |
| Lateral Movement (RDP) | Lateral Movement | High |
| Lateral Movement (SMB) | Lateral Movement | Medium |
| Credential Dumping | Credential Access | Critical |
| Security Log Cleared | Defense Evasion | Critical |
| Malware C2 Callback | Command and Control | Critical |
| Unauthorized Admin | Privilege Escalation | High |
| Suspicious PowerShell | Execution | High |
| Data Staging | Collection | Medium |
| Service Stop | Impact | Critical |
| Encrypted C2 Channel | Command and Control | High |
| After-Hours Login | Initial Access | Low |
| Impossible Travel | Initial Access | High |

## Running Tests

```bash
pytest tests/ -v
```

## Docker

```bash
docker-compose up --build
```

## Project Structure

```
threat_lens/          # core library
  ingest/             # log parsing and normalization
  detect/             # detection engine + YAML rules
  enrich/             # threat intelligence enrichment
  triage/             # alert classification + vuln tracking
  splunk/             # SPL queries and HEC forwarder
  report/             # incident report generator
simulate/             # log generator for testing
dashboard/            # streamlit app
playbooks/            # response playbooks per detection category
data/                 # feeds, raw logs, reports (gitignored except feeds)
tests/                # pytest suite
```
