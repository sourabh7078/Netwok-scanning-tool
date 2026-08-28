"""
main.py
-------
Entry point for the Network Scanning Tool (MCA Project)

This script ties together all five modules into one command-line
workflow:

    1. host_discovery.py   -> find which hosts are alive on a subnet
    2. port_scanner.py     -> find which TCP ports are open on each host
    3. banner_grabber.py   -> read service banners on open ports
    4. os_fingerprint.py   -> guess the OS family from the TTL
    5. report_generator.py -> save everything to JSON / CSV and print
                               a summary to the console

Usage:
    python main.py
    (then follow the interactive prompts)

Ethical / legal note:
    This tool must only be run against hosts and networks you own or
    have explicit written permission to test. Scanning networks
    without authorization may be illegal in your jurisdiction.
"""

import os
import sys

from host_discovery import scan_subnet
from port_scanner import scan_ports
from banner_grabber import grab_banners_for_ports
from os_fingerprint import get_ttl, guess_os_from_ttl
from report_generator import build_report_dict, save_json, save_csv, print_summary

OUTPUT_DIR = "scan_results"


def run_full_scan(cidr: str, start_port: int, end_port: int) -> list:
    """
    Run the complete pipeline: discover hosts, then port-scan, banner-
    grab and OS-fingerprint each one.

    Args:
        cidr: Subnet to discover hosts on, e.g. "192.168.1.0/24".
        start_port: First port to scan on each live host.
        end_port: Last port to scan on each live host.

    Returns:
        A list of per-host report dicts (see report_generator.build_report_dict).
    """
    print(f"\n[STEP 1] Discovering live hosts on {cidr} ...")
    live_hosts = scan_subnet(cidr)
    print(f"[STEP 1] Found {len(live_hosts)} live host(s).\n")

    all_reports = []

    for index, host in enumerate(live_hosts, start=1):
        print(f"[STEP 2] ({index}/{len(live_hosts)}) Scanning ports on {host} ...")
        open_ports = scan_ports(host, start_port, end_port)

        print(f"[STEP 3] Grabbing banners on {host} ...")
        banners = grab_banners_for_ports(host, open_ports)

        print(f"[STEP 4] Fingerprinting OS on {host} ...")
        ttl = get_ttl(host)
        os_guess = guess_os_from_ttl(ttl)

        report = build_report_dict(host, open_ports, banners, os_guess)
        all_reports.append(report)
        print_summary(report)

    return all_reports


def main():
    print("=" * 60)
    print(" NETWORK SCANNING TOOL - MCA PROJECT")
    print("=" * 60)
    print("This tool discovers live hosts, scans their open TCP ports,")
    print("grabs service banners, and produces a JSON/CSV audit report.")
    print("Only scan networks you own or are authorised to test.\n")

    cidr = input("Enter subnet (CIDR notation, e.g. 192.168.1.0/24): ").strip()
    start_port = int(input("Start port [default 1]: ") or 1)
    end_port = int(input("End port [default 1024]: ") or 1024)

    if not os.path.exists(OUTPUT_DIR):
        os.makedirs(OUTPUT_DIR)

    reports = run_full_scan(cidr, start_port, end_port)

    if not reports:
        print("[*] No live hosts found - nothing to report.")
        sys.exit(0)

    json_path = os.path.join(OUTPUT_DIR, "scan_report.json")
    csv_path = os.path.join(OUTPUT_DIR, "scan_report.csv")

    with open(json_path, "w", encoding="utf-8") as f:
        import json
        json.dump(reports, f, indent=4)

    save_csv(reports, csv_path)

    print(f"\n[*] Full scan complete.")
    print(f"[*] JSON report saved to: {json_path}")
    print(f"[*] CSV report saved to : {csv_path}")


if __name__ == "__main__":
    main()
