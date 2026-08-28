"""
host_discovery.py
------------------
Module 1 of the Network Scanning Tool (MCA Project)

Purpose:
    Discover which hosts are "alive" (reachable) on a given IP range or
    subnet by sending ICMP echo requests (ping) to every address and
    recording which ones respond. This is the first stage of the
    scanning pipeline: there is no point in port-scanning a host that
    does not exist on the network.

Design notes:
    - Uses the operating system's native `ping` utility via subprocess
      instead of raw sockets, because raw ICMP sockets require root/
      administrator privileges on most platforms. This keeps the tool
      portable across Windows and Linux without extra setup.
    - Uses a ThreadPoolExecutor so that up to `max_threads` hosts can be
      pinged concurrently, which makes scanning a /24 subnet (254 hosts)
      take a few seconds instead of several minutes.
"""

import ipaddress
import platform
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed


def ping_host(ip: str, timeout_ms: int = 800) -> bool:
    """
    Ping a single IP address once and return True if it responds.

    Args:
        ip: The IPv4 address to ping, as a string.
        timeout_ms: How long to wait for a reply, in milliseconds.

    Returns:
        True if the host replied to the ping, False otherwise.
    """
    system = platform.system().lower()

    if system == "windows":
        # -n 1  -> send exactly one echo request
        # -w    -> timeout in milliseconds
        command = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        # -c 1  -> send exactly one echo request
        # -W    -> timeout in seconds (Linux) / -t on some BSD variants
        timeout_s = max(1, round(timeout_ms / 1000))
        command = ["ping", "-c", "1", "-W", str(timeout_s), ip]

    try:
        result = subprocess.run(
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=(timeout_ms / 1000) + 1,
        )
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False
    except Exception:
        return False


def scan_subnet(cidr: str, max_threads: int = 50) -> list:
    """
    Discover live hosts across an entire subnet given in CIDR notation.

    Args:
        cidr: Subnet in CIDR form, e.g. "192.168.1.0/24".
        max_threads: Maximum number of concurrent ping workers.

    Returns:
        A sorted list of IP address strings that responded to ping.
    """
    network = ipaddress.ip_network(cidr, strict=False)
    hosts = [str(ip) for ip in network.hosts()]

    live_hosts = []
    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        future_to_ip = {executor.submit(ping_host, ip): ip for ip in hosts}
        for future in as_completed(future_to_ip):
            ip = future_to_ip[future]
            try:
                if future.result():
                    live_hosts.append(ip)
            except Exception:
                pass

    return sorted(live_hosts, key=lambda x: tuple(int(p) for p in x.split(".")))


if __name__ == "__main__":
    subnet = input("Enter subnet in CIDR notation (e.g. 192.168.1.0/24): ").strip()
    print(f"[*] Scanning {subnet} for live hosts...")
    alive = scan_subnet(subnet)
    print(f"[*] Discovered {len(alive)} live host(s):")
    for host in alive:
        print(f"    {host}")
