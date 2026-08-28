# Network Scanning Tool

A lightweight, pure-Python network reconnaissance tool for host discovery, TCP port scanning, service banner grabbing, and OS fingerprinting — with results exported to JSON and CSV.

Built entirely on the Python standard library, so it runs on Windows, Linux and macOS with no extra installs.

## Description

The tool automates the basic network audit workflow: given a subnet, it discovers which hosts are alive, scans each one for open TCP ports, attempts to identify the service and software version behind each open port, estimates the host's operating system family, and writes a consolidated report you can archive or diff against future scans.

```
Host        : 192.168.1.10
OS guess    : Linux / Unix / macOS (observed TTL=63, likely default=64)
Open ports  : 3
------------------------------------------------------------
     21/tcp  FTP          220 (vsftpd 3.0.3)
     22/tcp  SSH          SSH-2.0-OpenSSH_8.9p1 Ubuntu-3
     80/tcp  HTTP         HTTP/1.1 200 OK Server: Apache/2.4.52
```

## Modules

| File | Purpose |
|---|---|
| `main.py` | CLI entry point — orchestrates the full scan pipeline |
| `host_discovery.py` | Multithreaded ICMP ping sweep to find live hosts on a subnet |
| `port_scanner.py` | Multithreaded TCP connect scan over a configurable port range |
| `banner_grabber.py` | Reads service banners from open ports (with HTTP HEAD support) |
| `os_fingerprint.py` | TTL-based OS family heuristic |
| `report_generator.py` | Exports consolidated results to JSON and CSV |

## Dependencies

None — uses only the Python standard library (`socket`, `subprocess`, `ipaddress`, `concurrent.futures`, `json`, `csv`, `platform`, `re`, `datetime`).

- Python 3.9+

## Installation

```bash
git clone https://github.com/sourabh7078/Netwok-scanning-tool.git
cd Netwok-scanning-tool
```

No `pip install` step required.

## Usage

```bash
python3 main.py
```

You'll be prompted for a target subnet and port range:

```
Enter subnet (CIDR notation, e.g. 192.168.1.0/24): 192.168.1.0/24
Start port [default 1]: 1
End port [default 1024]: 1024
```

Reports are written to `scan_results/scan_report.json` and `scan_results/scan_report.csv`.

## ⚠️ Responsible Use

Only run this tool against networks and hosts you own or have explicit written authorization to test. Scanning networks without authorization may be illegal in your jurisdiction.

## License

Released under the [MIT License](LICENSE).
