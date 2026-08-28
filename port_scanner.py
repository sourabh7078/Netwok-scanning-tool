"""
port_scanner.py
----------------
Module 2 of the Network Scanning Tool (MCA Project)

Purpose:
    Given a single host, determine which TCP ports are open by
    attempting a full TCP three-way handshake (a "connect scan").
    This is the classic, most portable style of port scan: it does
    not require raw sockets or elevated privileges because it uses
    the standard `socket.connect()` call, the same call any normal
    client application uses.

Design notes:
    - A connect scan is chosen (over a SYN/stealth scan) deliberately:
      SYN scans need raw sockets and admin/root privileges, which is
      unsuitable for a portable academic project. Connect scans work
      identically on Windows, Linux and macOS with a standard user.
    - Threading is used to scan many ports in parallel, since a serial
      scan of 65535 ports at ~1 second timeout each would take far too
      long.
    - A short well-known-ports dictionary is included so the tool can
      label common services (HTTP, FTP, SSH, etc.) without needing an
      external database.
"""

import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP-Server", 68: "DHCP-Client", 69: "TFTP",
    80: "HTTP", 110: "POP3", 111: "RPCBIND", 123: "NTP", 135: "MSRPC",
    137: "NETBIOS-NS", 138: "NETBIOS-DGM", 139: "NETBIOS-SSN",
    143: "IMAP", 161: "SNMP", 194: "IRC", 389: "LDAP", 443: "HTTPS",
    445: "SMB", 465: "SMTPS", 514: "SYSLOG", 587: "SMTP-SUB",
    631: "IPP", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    1521: "ORACLE-DB", 1723: "PPTP", 3306: "MYSQL", 3389: "RDP",
    5432: "POSTGRESQL", 5900: "VNC", 6379: "REDIS", 8080: "HTTP-ALT",
    8443: "HTTPS-ALT", 27017: "MONGODB",
}


def scan_port(ip: str, port: int, timeout: float = 0.5) -> bool:
    """
    Attempt a TCP connect to (ip, port).

    Args:
        ip: Target IP address.
        port: Target TCP port number.
        timeout: Socket timeout in seconds.

    Returns:
        True if the connection succeeded (port is open), else False.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        try:
            result = sock.connect_ex((ip, port))
            return result == 0
        except (socket.timeout, OSError):
            return False


def scan_ports(ip: str, start_port: int = 1, end_port: int = 1024,
                max_threads: int = 100, timeout: float = 0.5) -> dict:
    """
    Scan a range of TCP ports on a single host in parallel.

    Args:
        ip: Target IP address.
        start_port: First port in the range (inclusive).
        end_port: Last port in the range (inclusive).
        max_threads: Number of concurrent scanning workers.
        timeout: Per-connection timeout, in seconds.

    Returns:
        A dict mapping open port number -> service name (or "UNKNOWN").
    """
    open_ports = {}
    ports = range(start_port, end_port + 1)

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        future_to_port = {
            executor.submit(scan_port, ip, port, timeout): port
            for port in ports
        }
        for future in as_completed(future_to_port):
            port = future_to_port[future]
            try:
                if future.result():
                    service = COMMON_PORTS.get(port, "UNKNOWN")
                    open_ports[port] = service
            except Exception:
                pass

    return dict(sorted(open_ports.items()))


if __name__ == "__main__":
    target = input("Enter target IP address: ").strip()
    start = int(input("Start port [default 1]: ") or 1)
    end = int(input("End port [default 1024]: ") or 1024)

    print(f"[*] Scanning {target} ports {start}-{end} ...")
    results = scan_ports(target, start, end)

    if results:
        print(f"[*] {len(results)} open port(s) found on {target}:")
        for port, service in results.items():
            print(f"    {port:>5}/tcp  open   {service}")
    else:
        print("[*] No open ports found in the given range.")
