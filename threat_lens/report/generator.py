from datetime import datetime
from pathlib import Path
from threat_lens.detect.mitre import get_tactic_name, get_technique_name


def generate_incident_report(alert, vuln=None, output_dir="data/reports"):
    """Write a markdown incident report for a single alert."""
    Path(output_dir).mkdir(parents=True, exist_ok=True)

    tactic = get_tactic_name(alert.mitre_tactic)
    technique = get_technique_name(alert.mitre_technique)
    ts = alert.timestamp.strftime("%Y-%m-%d %H:%M:%S") if hasattr(alert.timestamp, "strftime") else str(alert.timestamp)

    lines = [
        f"# Incident Report: {alert.rule_name}",
        f"",
        f"**Alert ID:** {alert.alert_id}",
        f"**Generated:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC",
        f"",
        f"## Summary",
        f"",
        f"- **Rule:** {alert.rule_name} ({alert.rule_id})",
        f"- **Severity:** {alert.severity.upper()}",
        f"- **MITRE Tactic:** {tactic} ({alert.mitre_tactic})",
        f"- **MITRE Technique:** {technique} ({alert.mitre_technique})",
        f"- **Triggered:** {ts}",
        f"- **Source IP:** {alert.source_ip}",
        f"- **Destination IP:** {alert.dest_ip}",
        f"- **Events:** {len(alert.event_ids)}",
        f"",
        f"## Description",
        f"",
        f"{alert.description}",
        f"",
    ]

    if alert.enrichment:
        lines.append("## Threat Intelligence Enrichment")
        lines.append("")
        for key, val in alert.enrichment.items():
            lines.append(f"- **{key}:** {val}")
        lines.append("")

    if vuln:
        lines.append("## Vulnerability Tracking")
        lines.append("")
        lines.append(f"- **Vuln ID:** {vuln.vuln_id}")
        lines.append(f"- **Status:** {vuln.status}")
        lines.append(f"- **Affected Host:** {vuln.affected_host}")
        dl = vuln.remediation_deadline
        if dl:
            dl_str = dl.strftime("%Y-%m-%d %H:%M") if hasattr(dl, "strftime") else str(dl)
            lines.append(f"- **Remediation Deadline:** {dl_str}")
        lines.append("")

    lines.extend([
        "## Recommended Actions",
        "",
        "1. Verify whether the source IP is authorized for this activity",
        "2. Check for related events in the same time window",
        "3. Escalate to the incident response team if confirmed malicious",
        "4. Document findings and update the vulnerability tracker",
        "",
    ])

    filename = f"{alert.alert_id}_{alert.rule_id}.md"
    filepath = Path(output_dir) / filename
    filepath.write_text("\n".join(lines), encoding="utf-8")
    return str(filepath)


def generate_summary_report(alerts, vulns, output_dir="data/reports"):
    """Write a summary markdown report for a pipeline run."""
    Path(output_dir).mkdir(parents=True, exist_ok=True)

    severity_counts = {}
    tactic_counts = {}
    for a in alerts:
        severity_counts[a.severity] = severity_counts.get(a.severity, 0) + 1
        tactic = get_tactic_name(a.mitre_tactic)
        tactic_counts[tactic] = tactic_counts.get(tactic, 0) + 1

    vuln_status = {}
    for v in vulns:
        vuln_status[v.status] = vuln_status.get(v.status, 0) + 1

    lines = [
        "# ThreatLens Pipeline Summary",
        f"",
        f"**Run time:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC",
        f"",
        f"## Alerts",
        f"",
        f"Total: **{len(alerts)}**",
        f"",
        "| Severity | Count |",
        "|----------|-------|",
    ]
    for sev in ["critical", "high", "medium", "low", "info"]:
        if sev in severity_counts:
            lines.append(f"| {sev} | {severity_counts[sev]} |")

    lines.extend([
        "",
        "## MITRE ATT&CK Coverage",
        "",
        "| Tactic | Alerts |",
        "|--------|--------|",
    ])
    for tactic, cnt in sorted(tactic_counts.items(), key=lambda x: -x[1]):
        lines.append(f"| {tactic} | {cnt} |")

    lines.extend([
        "",
        f"## Vulnerabilities Tracked",
        f"",
        f"Total: **{len(vulns)}**",
        "",
    ])
    for status, cnt in vuln_status.items():
        lines.append(f"- {status}: {cnt}")

    filepath = Path(output_dir) / "summary.md"
    filepath.write_text("\n".join(lines), encoding="utf-8")
    return str(filepath)
