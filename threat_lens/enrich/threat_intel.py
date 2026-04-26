import csv
from pathlib import Path


class ThreatIntelEnricher:
    def __init__(self, feeds_dir="data/feeds"):
        self.bad_ips = set()
        self.bad_domains = set()
        self.ip_context = {}
        self._load_feeds(feeds_dir)

    def _load_feeds(self, feeds_dir):
        feeds_path = Path(feeds_dir)

        ip_file = feeds_path / "known_bad_ips.csv"
        if ip_file.exists():
            with open(ip_file, "r") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    ip = row.get("ip", "").strip()
                    if ip:
                        self.bad_ips.add(ip)
                        self.ip_context[ip] = {
                            "threat_type": row.get("threat_type", "unknown"),
                            "confidence": row.get("confidence", "medium"),
                            "source": row.get("source", ""),
                            "last_seen": row.get("last_seen", ""),
                        }

        domain_file = feeds_path / "known_bad_domains.csv"
        if domain_file.exists():
            with open(domain_file, "r") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    domain = row.get("domain", "").strip()
                    if domain:
                        self.bad_domains.add(domain)

    def enrich_alert(self, alert):
        """Add threat intel context to an alert if its IPs match known-bad indicators."""
        enrichment = {}

        if alert.source_ip in self.bad_ips:
            enrichment["source_ip_threat"] = self.ip_context.get(alert.source_ip, {})
            enrichment["source_ip_known_bad"] = True

        if alert.dest_ip in self.bad_ips:
            enrichment["dest_ip_threat"] = self.ip_context.get(alert.dest_ip, {})
            enrichment["dest_ip_known_bad"] = True

        if enrichment:
            alert.enrichment.update(enrichment)
            # bump severity if hitting a known-bad indicator
            if alert.severity in ("low", "medium"):
                alert.severity = "high"

        return alert

    def enrich_batch(self, alerts):
        return [self.enrich_alert(a) for a in alerts]

    def is_known_bad_ip(self, ip):
        return ip in self.bad_ips

    def get_feed_stats(self):
        return {
            "known_bad_ips": len(self.bad_ips),
            "known_bad_domains": len(self.bad_domains),
        }
