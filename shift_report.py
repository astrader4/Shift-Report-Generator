import csv
import logging
from pathlib import Path
from collections import Counter
from datetime import datetime, timezone

LOG_FORMAT = "%(asctime)s | %(levelname)s | %(message)s"
logging.basicConfig(level=logging.INFO, format=LOG_FORMAT)

# --- Config ---
INPUT_FILE = Path(r"c:\Users\astra\OneDrive\Desktop\Cyber Projects\Failed-logins\failed_logins_normalized.csv")
REPORT_DIR = Path(__file__).parent
OFFENDER_THRESHOLD = 5  # failed attempts (same threshold as Project 2/3)


# --- Input ---
def load_events(csv_path: Path) -> list[dict]:
    logging.info("Loading events from: %s", csv_path)
    with csv_path.open(newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        events = list(reader)
    logging.info("Loaded %d events", len(events))
    return events


# --- Analysis ---
def total_failed_logins(events: list[dict]) -> int:
    return len(events)


def breakdown_by_host(events: list[dict]) -> Counter:
    return Counter(e.get("computer") for e in events if e.get("computer"))


def breakdown_by_origin(events: list[dict]) -> Counter:
    return Counter(e.get("event_origin") for e in events if e.get("event_origin"))


def breakdown_by_failure_reason(events: list[dict]) -> Counter:
    return Counter(e.get("failure_reason") for e in events if e.get("failure_reason"))


def top_offenders(events: list[dict], threshold: int = OFFENDER_THRESHOLD) -> list[str]:
    """
    Count events per IP and per host independently, then flag any entry
    that meets or exceeds the threshold. Distinct from breakdown_by_host,
    which reports the full picture rather than just the flagged subset.
    """
    ip_counts = Counter(e.get("ip_address") for e in events if e.get("ip_address") and e.get("ip_address") != "-")
    host_counts = Counter(e.get("computer") for e in events if e.get("computer"))

    flags = []
    for ip, count in ip_counts.most_common():
        if count >= threshold:
            flags.append(f"[FLAG] IP {ip} - {count} events")
    for host, count in host_counts.most_common():
        if count >= threshold:
            flags.append(f"[FLAG] Host {host} - {count} events")

    return flags


# --- Report building ---
def build_report(events: list[dict]) -> str:
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    total = total_failed_logins(events)
    hosts = breakdown_by_host(events)
    origins = breakdown_by_origin(events)
    reasons = breakdown_by_failure_reason(events)
    flags = top_offenders(events)

    lines = []
    lines.append("=" * 50)
    lines.append(" SECURITY SHIFT REPORT")
    lines.append(f" Generated: {generated_at}")
    lines.append(f" Source: {INPUT_FILE.name}")
    lines.append("=" * 50)

    lines.append("\nSUMMARY")
    lines.append(f"  Total failed login events: {total}")

    lines.append("\nBREAKDOWN BY HOST")
    if hosts:
        for host, count in hosts.most_common():
            lines.append(f"  {host}: {count}")
    else:
        lines.append("  (none)")

    lines.append("\nBREAKDOWN BY ORIGIN")
    if origins:
        for origin, count in origins.most_common():
            lines.append(f"  {origin}: {count}")
    else:
        lines.append("  (none)")

    lines.append(f"\nTOP OFFENDERS (>= {OFFENDER_THRESHOLD} events)")
    if flags:
        lines.extend(f"  {flag}" for flag in flags)
    else:
        lines.append("  (none)")

    lines.append("\nBREAKDOWN BY FAILURE REASON")
    if reasons:
        for reason, count in reasons.most_common():
            lines.append(f"  {reason}: {count}")
    else:
        lines.append("  (none)")

    lines.append("=" * 50)

    return "\n".join(lines)


# --- Output ---
def export_report(report_text: str, report_dir: Path) -> Path:
    timestamp = datetime.now().strftime("%Y-%m-%d_%H%M")
    output_path = report_dir / f"shift_report_{timestamp}.txt"
    output_path.write_text(report_text, encoding="utf-8")
    logging.info("Report exported to: %s", output_path)
    return output_path


# --- Main ---
def main():
    events = load_events(INPUT_FILE)
    report = build_report(events)
    print(report)
    export_report(report, REPORT_DIR)
    logging.info("Execution complete")


if __name__ == "__main__":
    main()
