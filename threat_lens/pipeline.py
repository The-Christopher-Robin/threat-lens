"""
Main pipeline: ingest -> detect -> enrich -> triage -> track -> report.
"""

import yaml
from pathlib import Path

from threat_lens.db import EventStore
from threat_lens.ingest.parser import parse_log_file
from threat_lens.ingest.normalizer import normalize_batch
from threat_lens.detect.engine import DetectionEngine
from threat_lens.enrich.threat_intel import ThreatIntelEnricher
from threat_lens.triage.classifier import classify_batch, prioritize
from threat_lens.triage.tracker import track_alerts
from threat_lens.splunk.queries import SplunkForwarder
from threat_lens.report.generator import generate_incident_report, generate_summary_report


def load_config(config_path="config/settings.yaml"):
    with open(config_path, "r") as f:
        return yaml.safe_load(f)


def run(config_path="config/settings.yaml"):
    cfg = load_config(config_path)

    db = EventStore(cfg["pipeline"]["database"])
    engine = DetectionEngine(cfg["detection"]["rules_dir"])
    enricher = ThreatIntelEnricher(cfg["enrichment"]["feeds_dir"])
    forwarder = SplunkForwarder(cfg.get("splunk"))

    print(f"Loaded {engine.get_rule_count()} detection rules")
    print(f"Threat intel feeds: {enricher.get_feed_stats()}")

    # 1. ingest
    raw_dir = Path(cfg["pipeline"]["raw_log_dir"])
    all_events = []
    if raw_dir.exists():
        for log_file in sorted(raw_dir.iterdir()):
            if log_file.is_file() and log_file.suffix in (".log", ".json"):
                events = parse_log_file(str(log_file))
                print(f"  Parsed {len(events)} events from {log_file.name}")
                all_events.extend(events)

    if not all_events:
        print("No events found. Run the log generator first:")
        print("  python -m simulate.log_generator")
        db.close()
        return

    # 2. normalize
    all_events = normalize_batch(all_events)
    db.insert_events(all_events)
    print(f"Ingested {len(all_events)} events into database")

    # 3. forward to Splunk (or local file)
    forwarded = forwarder.forward(all_events)
    print(f"Forwarded {forwarded} events to Splunk index")

    # 4. detect
    alerts = engine.run(all_events)
    print(f"Detection engine produced {len(alerts)} alerts")

    # 5. enrich
    alerts = enricher.enrich_batch(alerts)
    enriched_count = sum(1 for a in alerts if a.enrichment)
    print(f"Enriched {enriched_count} alerts with threat intel")

    # 6. classify and prioritize
    alerts = classify_batch(alerts)
    alerts = prioritize(alerts)

    # 7. persist alerts
    for alert in alerts:
        db.insert_alert(alert)

    # 8. track vulnerabilities
    vulns = track_alerts(alerts)
    for v in vulns:
        db.insert_vulnerability(v)
    print(f"Tracking {len(vulns)} vulnerabilities")

    # 9. generate reports
    report_dir = cfg.get("reporting", {}).get("output_dir", "data/reports")
    for alert in alerts:
        matching_vuln = next((v for v in vulns if v.alert_id == alert.alert_id), None)
        generate_incident_report(alert, vuln=matching_vuln, output_dir=report_dir)

    summary_path = generate_summary_report(alerts, vulns, output_dir=report_dir)
    print(f"Reports written to {report_dir}/")

    # summary
    severity_counts = {}
    for a in alerts:
        severity_counts[a.severity] = severity_counts.get(a.severity, 0) + 1
    print("\nAlert breakdown:")
    for sev in ["critical", "high", "medium", "low", "info"]:
        if sev in severity_counts:
            print(f"  {sev:10s}: {severity_counts[sev]}")

    db.close()
    print("\nPipeline complete.")


if __name__ == "__main__":
    run()
