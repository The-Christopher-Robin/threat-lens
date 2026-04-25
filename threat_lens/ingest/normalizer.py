from threat_lens.models import Event

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def normalize_event(event: Event) -> Event:
    """Clean and normalize fields on an Event."""
    if event.severity not in SEVERITY_ORDER:
        event.severity = "info"

    if event.protocol:
        event.protocol = event.protocol.lower()

    if not event.dest_port:
        event.dest_port = 0

    event.source_ip = event.source_ip.strip()
    event.dest_ip = event.dest_ip.strip()
    event.hostname = event.hostname.strip().lower()
    event.username = event.username.strip().lower()

    return event


def normalize_batch(events):
    return [normalize_event(ev) for ev in events]
