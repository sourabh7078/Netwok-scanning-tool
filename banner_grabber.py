"""
banner_grabber.py
------------------
Module 3 of the Network Scanning Tool (MCA Project)

Purpose:
    Once an open port has been found by port_scanner.py, this module
    connects to that port and reads whatever "banner" (greeting text)
    the service sends back. Many services (FTP, SSH, SMTP, HTTP)
    announce their software name and version as soon as a client
    connects, which is very useful for a network inventory / audit
    report - it lets the tool distinguish "port 22 is open" from
    "port 22 is running OpenSSH 8.9".

Design notes:
    - For most protocols we simply read whatever the server sends
      first (a passive read).
    - For HTTP(S)-like ports, the server usually will not speak first,
      so we send a minimal HTTP HEAD request to elicit a response
      header that reveals the "Server:" field.
    - All socket operations are wrapped in short timeouts so that one
      slow / unresponsive service cannot stall the whole scan.
"""

import socket

HTTP_PORTS = {80, 8080, 8000, 8888}


def grab_banner(ip: str, port: int, timeout: float = 1.5) -> str:
    """
    Attempt to retrieve the service banner for a single open port.

    Args:
        ip: Target IP address.
        port: Target TCP port (assumed already known to be open).
        timeout: Socket timeout, in seconds.

    Returns:
        A cleaned-up string containing the banner text, or a short
        placeholder message if nothing could be read.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))

            if port in HTTP_PORTS:
                request = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n"
                sock.sendall(request.encode())

            data = sock.recv(1024)
            banner = data.decode(errors="ignore").strip()
            return banner if banner else "No banner received"

    except (socket.timeout, ConnectionRefusedError, OSError):
        return "Could not retrieve banner"


def grab_banners_for_ports(ip: str, open_ports: dict) -> dict:
    """
    Run grab_banner() for every open port discovered by the port scanner.

    Args:
        ip: Target IP address.
        open_ports: dict of {port: service_name} as returned by
            port_scanner.scan_ports().

    Returns:
        dict of {port: banner_text}
    """
    banners = {}
    for port in open_ports:
        banners[port] = grab_banner(ip, port)
    return banners


if __name__ == "__main__":
    target = input("Enter target IP address: ").strip()
    port_input = input("Enter open port number: ").strip()
    port = int(port_input)

    print(f"[*] Grabbing banner from {target}:{port} ...")
    banner_text = grab_banner(target, port)
    print(f"[*] Banner:\n{banner_text}")
