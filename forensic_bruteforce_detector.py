import argparse
import hashlib
import json
import re
import csv
from collections import defaultdict
from datetime import datetime
from pathlib import Path
import matplotlib.pyplot as plt


# =========================================================
# CONFIGURATION
# =========================================================

FAILED_THRESHOLD = 5
WINDOW_SECONDS = 60
LOG_YEAR = 2026


# =========================================================
# LOG PATTERN
# =========================================================

LOG_PATTERN = re.compile(
    r"^(?P<month>\w{3})\s+"
    r"(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"sshd\[(?P<pid>\d+)\]:\s+"
    r"(?P<status>Accepted|Failed)\s+"
    r"password\s+for\s+"
    r"(?:invalid user\s+)?"
    r"(?P<user>\S+)\s+from\s+"
    r"(?P<ip>[\d.]+)\s+"
    r"port\s+(?P<port>\d+)"
)


# =========================================================
# EVIDENCE HASHING
# =========================================================

def compute_evidence_hash(filepath: Path) -> str:
    sha256 = hashlib.sha256()

    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


# =========================================================
# LOG PARSING
# =========================================================

def parse_log(filepath: Path):

    events = []
    unparsed = 0

    with open(filepath, "r", errors="replace") as f:

        for lineno, raw in enumerate(f, start=1):

            line = raw.strip()

            if not line:
                continue

            match = LOG_PATTERN.match(line)

            if not match:
                unparsed += 1
                continue

            data = match.groupdict()

            timestamp_string = (
                f"{LOG_YEAR} "
                f"{data['month']} "
                f"{data['day']} "
                f"{data['time']}"
            )

            timestamp = datetime.strptime(
                timestamp_string,
                "%Y %b %d %H:%M:%S"
            )

            events.append({
                "line_no": lineno,
                "timestamp": timestamp,
                "status": (
                    "success"
                    if data["status"] == "Accepted"
                    else "failed"
                ),
                "user": data["user"],
                "ip": data["ip"],
                "port": data["port"],
                "raw": line
            })

    events.sort(key=lambda e: e["timestamp"])

    return events, unparsed


# =========================================================
# SLIDING-WINDOW BRUTE-FORCE DETECTION
# =========================================================

def detect_bruteforce(
    events,
    threshold=FAILED_THRESHOLD,
    window=WINDOW_SECONDS
):

    by_ip = defaultdict(list)

    for event in events:

        if event["status"] == "failed":
            by_ip[event["ip"]].append(event)

    flagged = {}

    for ip, fails in by_ip.items():

        fails.sort(key=lambda e: e["timestamp"])

        start_idx = 0

        for end_idx in range(len(fails)):

            while (
                fails[end_idx]["timestamp"]
                - fails[start_idx]["timestamp"]
            ).total_seconds() > window:

                start_idx += 1

            count_in_window = (
                end_idx - start_idx + 1
            )

            if count_in_window >= threshold:

                window_events = fails[start_idx:end_idx + 1]

                targeted_users = sorted(
                    set(
                        event["user"]
                        for event in window_events
                    )
                )

                info = flagged.setdefault(
                    ip,
                    {
                        "ip": ip,
                        "total_failed_attempts": 0,
                        "targeted_usernames": set(),
                        "first_attempt": window_events[0]["timestamp"],
                        "last_attempt": window_events[-1]["timestamp"],
                        "peak_attempts_per_window": 0
                    }
                )

                info["total_failed_attempts"] = len(fails)

                info["targeted_usernames"].update(
                    targeted_users
                )

                info["first_attempt"] = min(
                    info["first_attempt"],
                    window_events[0]["timestamp"]
                )

                info["last_attempt"] = max(
                    info["last_attempt"],
                    window_events[-1]["timestamp"]
                )

                info["peak_attempts_per_window"] = max(
                    info["peak_attempts_per_window"],
                    count_in_window
                )

    return flagged


# =========================================================
# COMPROMISE DETECTION
# =========================================================

def detect_compromise(events, flagged_ips):

    compromises = []

    for event in events:

        if (
            event["status"] == "success"
            and event["ip"] in flagged_ips
        ):
            compromises.append(event)

    return compromises


# =========================================================
# TIMELINE RECONSTRUCTION
# =========================================================

def build_timeline(events, ip):

    ip_events = [
        event
        for event in events
        if event["ip"] == ip
    ]

    ip_events.sort(
        key=lambda e: e["timestamp"]
    )

    timeline = [
        {
            "timestamp": event["timestamp"].isoformat(),
            "status": event["status"],
            "user": event["user"]
        }
        for event in ip_events
    ]

    return timeline


# =========================================================
# JSON SERIALIZATION
# =========================================================

def serialize_flagged(flagged):

    result = {}

    for ip, info in flagged.items():

        result[ip] = {
            "ip": info["ip"],
            "total_failed_attempts":
                info["total_failed_attempts"],
            "targeted_usernames":
                sorted(info["targeted_usernames"]),
            "first_attempt":
                info["first_attempt"].isoformat(),
            "last_attempt":
                info["last_attempt"].isoformat(),
            "peak_attempts_per_window":
                info["peak_attempts_per_window"]
        }

    return result


# =========================================================
# TIMELINE VISUALIZATION
# =========================================================

def generate_timeline_plot(events, output_file):

    if not events:
        return

    timestamps = [
        event["timestamp"]
        for event in events
    ]

    values = [
        1 if event["status"] == "failed" else 2
        for event in events
    ]

    labels = [
        "Failed" if event["status"] == "failed"
        else "Success"
        for event in events
    ]

    plt.figure(figsize=(12, 6))

    plt.scatter(
        timestamps,
        values,
        marker="o"
    )

    for x, y, label in zip(
        timestamps,
        values,
        labels
    ):
        plt.annotate(
            label,
            (x, y),
            xytext=(0, 8),
            textcoords="offset points"
        )

    plt.yticks(
        [1, 2],
        ["Failed Login", "Successful Login"]
    )

    plt.xlabel("Timestamp")
    plt.ylabel("Authentication Status")
    plt.title("Forensic SSH Authentication Timeline")

    plt.xticks(rotation=45)

    plt.tight_layout()

    plt.savefig(output_file)

    plt.close()


# =========================================================
# CSV REPORT
# =========================================================

def generate_csv(flagged, output_file):

    with open(
        output_file,
        "w",
        newline="",
        encoding="utf-8"
    ) as f:

        writer = csv.writer(f)

        writer.writerow([
            "IP",
            "Total Failed Attempts",
            "Targeted Usernames",
            "First Attempt",
            "Last Attempt",
            "Peak Attempts Per Window"
        ])

        for ip, info in flagged.items():

            writer.writerow([
                ip,
                info["total_failed_attempts"],
                ", ".join(
                    sorted(info["targeted_usernames"])
                ),
                info["first_attempt"].isoformat(),
                info["last_attempt"].isoformat(),
                info["peak_attempts_per_window"]
            ])


# =========================================================
# TEXT FORENSIC SUMMARY
# =========================================================

def generate_summary(
    evidence_file,
    evidence_hash,
    events,
    unparsed,
    flagged,
    compromises,
    output_file
):

    with open(
        output_file,
        "w",
        encoding="utf-8"
    ) as f:

        f.write("FORENSIC BRUTE-FORCE DETECTION REPORT\n")
        f.write("=" * 50 + "\n\n")

        f.write(f"Evidence File: {evidence_file}\n")
        f.write(f"SHA-256 Hash: {evidence_hash}\n")
        f.write(f"Total Events Parsed: {len(events)}\n")
        f.write(f"Unparsed Lines: {unparsed}\n")
        f.write(
            f"Detection Threshold: "
            f"{FAILED_THRESHOLD} failed attempts / "
            f"{WINDOW_SECONDS} seconds\n\n"
        )

        f.write("FLAGGED ATTACKER IPS\n")
        f.write("-" * 50 + "\n")

        if not flagged:
            f.write("No brute-force attacker IPs detected.\n")

        for ip, info in flagged.items():

            f.write(f"\nAttacker IP: {ip}\n")
            f.write(
                f"Total Failed Attempts: "
                f"{info['total_failed_attempts']}\n"
            )

            f.write(
                "Targeted Usernames: "
                + ", ".join(
                    sorted(info["targeted_usernames"])
                )
                + "\n"
            )

            f.write(
                f"First Attempt: "
                f"{info['first_attempt']}\n"
            )

            f.write(
                f"Last Attempt: "
                f"{info['last_attempt']}\n"
            )

            f.write(
                f"Peak Attempts Per Window: "
                f"{info['peak_attempts_per_window']}\n"
            )

        f.write("\nCOMPROMISE DETECTION\n")
        f.write("-" * 50 + "\n")

        if not compromises:

            f.write(
                "No successful login from a flagged IP detected.\n"
            )

        else:

            for event in compromises:

                f.write(
                    f"Possible Account Compromise: "
                    f"User={event['user']}, "
                    f"IP={event['ip']}, "
                    f"Time={event['timestamp']}\n"
                )


# =========================================================
# MAIN TOOL EXECUTION
# =========================================================

def main():

    parser = argparse.ArgumentParser(
        description=(
            "Forensic SSH Brute-Force "
            "Detection Tool"
        )
    )

    parser.add_argument(
        "logfile",
        help="Path to SSH authentication log"
    )

    parser.add_argument(
        "--out",
        default="results",
        help="Output directory"
    )

    args = parser.parse_args()

    logfile = Path(args.logfile)
    output_dir = Path(args.out)

    output_dir.mkdir(
        parents=True,
        exist_ok=True
    )

    if not logfile.exists():

        print(
            f"Error: Evidence file not found: {logfile}"
        )

        return

    # -----------------------------------------------------
    # STEP 1: SHA-256 Evidence Hash
    # -----------------------------------------------------

    evidence_hash = compute_evidence_hash(
        logfile
    )

    # -----------------------------------------------------
    # STEP 2: Parse Authentication Log
    # -----------------------------------------------------

    events, unparsed = parse_log(
        logfile
    )

    # -----------------------------------------------------
    # STEP 3: Detect Brute Force
    # -----------------------------------------------------

    flagged = detect_bruteforce(
        events
    )

    # -----------------------------------------------------
    # STEP 4: Detect Possible Compromise
    # -----------------------------------------------------

    flagged_ips = set(flagged.keys())

    compromises = detect_compromise(
        events,
        flagged_ips
    )

    # -----------------------------------------------------
    # STEP 5: Generate JSON Report
    # -----------------------------------------------------

    json_report = {
        "evidence_file": str(logfile),
        "sha256": evidence_hash,
        "total_events": len(events),
        "unparsed_lines": unparsed,
        "failed_threshold": FAILED_THRESHOLD,
        "window_seconds": WINDOW_SECONDS,
        "flagged_ips": serialize_flagged(flagged),
        "compromises": [
            {
                "timestamp":
                    event["timestamp"].isoformat(),
                "status":
                    event["status"],
                "user":
                    event["user"],
                "ip":
                    event["ip"],
                "port":
                    event["port"]
            }
            for event in compromises
        ]
    }

    with open(
        output_dir / "forensic_report.json",
        "w",
        encoding="utf-8"
    ) as f:

        json.dump(
            json_report,
            f,
            indent=4
        )

    # -----------------------------------------------------
    # STEP 6: Generate CSV
    # -----------------------------------------------------

    generate_csv(
        flagged,
        output_dir / "flagged_events.csv"
    )

    # -----------------------------------------------------
    # STEP 7: Generate Text Summary
    # -----------------------------------------------------

    generate_summary(
        logfile,
        evidence_hash,
        events,
        unparsed,
        flagged,
        compromises,
        output_dir / "forensic_summary.txt"
    )

    # -----------------------------------------------------
    # STEP 8: Generate Timeline
    # -----------------------------------------------------

    for ip in flagged_ips:

        timeline_events = [
            event
            for event in events
            if event["ip"] == ip
        ]

        generate_timeline_plot(
            timeline_events,
            output_dir / "attack_timeline.png"
        )

        break

    # -----------------------------------------------------
    # FINAL OUTPUT
    # -----------------------------------------------------

    print("\nForensic analysis completed successfully.")
    print(f"Evidence SHA-256: {evidence_hash}")
    print(f"Events parsed: {len(events)}")
    print(f"Unparsed lines: {unparsed}")
    print(
        f"Flagged attacker IPs: "
        f"{len(flagged)}"
    )
    print(
        f"Possible compromises: "
        f"{len(compromises)}"
    )
    print(
        f"Reports saved to: "
        f"{output_dir}"
    )


if __name__ == "__main__":
    main()