import yaml
import re
from pathlib import Path
from datetime import datetime, timedelta
from collections import defaultdict
from threat_lens.models import Alert
from threat_lens.detect.mitre import get_tactic_name, get_technique_name


class DetectionEngine:
    def __init__(self, rules_dir="threat_lens/detect/rules"):
        self.rules = []
        self._load_rules(rules_dir)

    def _load_rules(self, rules_dir):
        rules_path = Path(rules_dir)
        if not rules_path.exists():
            return
        for f in sorted(rules_path.glob("*.yaml")):
            with open(f, "r") as fh:
                try:
                    rule = yaml.safe_load(fh)
                    if rule and self._validate_rule(rule):
                        self.rules.append(rule)
                except yaml.YAMLError:
                    continue

    def _validate_rule(self, rule):
        required = ["name", "id", "mitre_tactic", "mitre_technique", "severity", "conditions"]
        return all(k in rule for k in required)

    def run(self, events):
        """Run all rules against a batch of events. Returns a list of Alerts."""
        alerts = []
        for rule in self.rules:
            matched = self._evaluate_rule(rule, events)
            if matched:
                alerts.extend(matched)
        return alerts

    def _evaluate_rule(self, rule, events):
        conditions = rule["conditions"]
        threshold = rule.get("threshold")
        window_minutes = rule.get("window_minutes", 5)
        alerts = []

        if threshold:
            alerts = self._threshold_rule(rule, events, conditions, threshold, window_minutes)
        else:
            alerts = self._simple_rule(rule, events, conditions)

        return alerts

    def _simple_rule(self, rule, events, conditions):
        """Match events where all conditions are true."""
        alerts = []
        for ev in events:
            if self._event_matches(ev, conditions):
                alert = Alert(
                    event_ids=[ev.event_id],
                    rule_name=rule["name"],
                    rule_id=rule["id"],
                    mitre_tactic=rule["mitre_tactic"],
                    mitre_technique=rule["mitre_technique"],
                    severity=rule["severity"],
                    description=rule.get("description", rule["name"]),
                    source_ip=ev.source_ip,
                    dest_ip=ev.dest_ip,
                    timestamp=ev.timestamp,
                )
                alerts.append(alert)
        return alerts

    def _threshold_rule(self, rule, events, conditions, threshold, window_minutes):
        """Fire when matching event count exceeds threshold within a time window."""
        matching = [ev for ev in events if self._event_matches(ev, conditions)]
        if not matching:
            return []

        group_by = rule.get("group_by", "source_ip")
        groups = defaultdict(list)
        for ev in matching:
            key = getattr(ev, group_by, ev.source_ip)
            groups[key].append(ev)

        alerts = []
        window = timedelta(minutes=window_minutes)

        for key, group_events in groups.items():
            group_events.sort(key=lambda e: e.timestamp)
            # sliding window
            i = 0
            for j, ev in enumerate(group_events):
                while i < j and (ev.timestamp - group_events[i].timestamp) > window:
                    i += 1
                count = j - i + 1
                if count >= threshold:
                    event_ids = [e.event_id for e in group_events[i:j+1]]
                    alert = Alert(
                        event_ids=event_ids,
                        rule_name=rule["name"],
                        rule_id=rule["id"],
                        mitre_tactic=rule["mitre_tactic"],
                        mitre_technique=rule["mitre_technique"],
                        severity=rule["severity"],
                        description=f"{rule.get('description', rule['name'])} ({count} events from {key})",
                        source_ip=group_events[i].source_ip,
                        dest_ip=group_events[i].dest_ip,
                        timestamp=ev.timestamp,
                    )
                    alerts.append(alert)
                    break  # one alert per group

        return alerts

    def _event_matches(self, event, conditions):
        """Check if a single event matches all conditions in a rule."""
        for cond in conditions:
            field = cond["field"]
            operator = cond["operator"]
            value = cond["value"]

            ev_val = getattr(event, field, None)
            if ev_val is None:
                return False

            if not self._check_condition(ev_val, operator, value):
                return False
        return True

    def _check_condition(self, ev_val, operator, value):
        if operator == "equals":
            return str(ev_val).lower() == str(value).lower()
        elif operator == "not_equals":
            return str(ev_val).lower() != str(value).lower()
        elif operator == "contains":
            return str(value).lower() in str(ev_val).lower()
        elif operator == "regex":
            return bool(re.search(str(value), str(ev_val), re.IGNORECASE))
        elif operator == "gt":
            return float(ev_val) > float(value)
        elif operator == "lt":
            return float(ev_val) < float(value)
        elif operator == "gte":
            return float(ev_val) >= float(value)
        elif operator == "in":
            if isinstance(value, list):
                return str(ev_val).lower() in [str(v).lower() for v in value]
            return str(ev_val).lower() in str(value).lower()
        elif operator == "not_in":
            if isinstance(value, list):
                return str(ev_val).lower() not in [str(v).lower() for v in value]
            return str(ev_val).lower() not in str(value).lower()
        return False

    def get_rule_count(self):
        return len(self.rules)

    def get_rules_by_tactic(self):
        by_tactic = defaultdict(list)
        for r in self.rules:
            tactic_name = get_tactic_name(r["mitre_tactic"])
            by_tactic[tactic_name].append(r)
        return dict(by_tactic)
