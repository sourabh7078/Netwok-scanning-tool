"""
report_generator.py
--------------------
Module 5 of the Network Scanning Tool (MCA Project)

Purpose:
    Persist the results collected by the other modules (live hosts,
    open ports, banners, OS guess) into structured output files -
    both JSON (for machine-readable re-use, e.g. feeding into another
    tool) and CSV (for opening directly in Excel, which examiners and
    network administrators commonly expect in an audit report).

Design notes:
    - Kept deliberately dependency-free (uses only the standard
      library `json` and `csv` modules) so the whole project runs with
      a stock Python installation and no `pip install` step.
    - Also generates a simple plain-text summary suitable for pasting
      into a project report or printing to console.
"""

import csv
import json
from datetime import datetime


def build_report_dict(host: str, open_ports: dict, banners: dict, os_guess: str) -> dict:
    """
    Assemble a single host's scan results into one structured record.

    Args:
        host: The IP address that was scanned.
        open_ports: dict of {port: service_name}.
        banners: dict of {port: banner_text}.
        os_guess: OS fingerprint guess string.

    Returns:
        A dict ready to be serialized to JSON/CSV.
    """
    return {
        "host": host,
        "scan_time": datetime.now().isoformat(timespec="seconds"),
        "os_guess": os_guess,
        "open_ports": [
            {
                "port": port,
                "service": service,
                "banner": banners.get(port, "N/A"),
            }
            for port, service in open_ports.items()
        ],
    }


def save_json(report: dict, filepath: str) -> None:
    """Write a single host's report dict to a JSON file."""
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=4)


def save_csv(reports: list, filepath: str) -> None:
    """
    Write one or more host reports to a flat CSV file, one row per
    open port (so a host with 5 open ports produces 5 rows).

    Args:
        reports: A list of report dicts, as produced by build_report_dict().
        filepath: Destination CSV path.
    """
    fieldnames = ["host", "scan_time", "os_guess", "port", "service", "banner"]

    with open(filepath, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for report in reports:
            if not report["open_ports"]:
                writer.writerow({
                    "host": report["host"],
                    "scan_time": report["scan_time"],
                    "os_guess": report["os_guess"],
                    "port": "",
                    "service": "",
                    "banner": "",
                })
            for entry in report["open_ports"]:
                writer.writerow({
                    "host": report["host"],
                    "scan_time": report["scan_time"],
                    "os_guess": report["os_guess"],
                    "port": entry["port"],
                    "service": entry["service"],
                    "banner": entry["banner"],
                })


def print_summary(report: dict) -> None:
    """Print a human-readable summary of one host's scan to the console."""
    print("=" * 60)
    print(f"Host        : {report['host']}")
    print(f"Scan time   : {report['scan_time']}")
    print(f"OS guess    : {report['os_guess']}")
    print(f"Open ports  : {len(report['open_ports'])}")
    print("-" * 60)
    for entry in report["open_ports"]:
        print(f"  {entry['port']:>5}/tcp  {entry['service']:<12} {entry['banner'][:40]}")
    print("=" * 60)
