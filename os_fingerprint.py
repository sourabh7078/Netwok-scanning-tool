"""
os_fingerprint.py
------------------
Module 4 of the Network Scanning Tool (MCA Project)

Purpose:
    Provide a very lightweight, best-effort guess at a target host's
    operating system family by inspecting the Time-To-Live (TTL) value
    on the IP packets it sends back in response to a ping. This is a
    well-known, simple heuristic technique (not a substitute for a
    full tool such as Nmap's -O flag, which uses many more packet
    characteristics) but it is well within the scope of an academic
    project and demonstrates the underlying networking concept clearly.

Design notes:
    - Different operating systems ship with different default TTL
      values: Linux/Unix systems commonly default to 64, Windows
      systems commonly default to 128, and many network devices/
      older Unix systems default to 255.
    - Because TTL decreases by 1 at every router hop between the
      target and the scanner, the *observed* TTL will usually be a
      little lower than the original default. The heuristic therefore
      rounds up to the nearest common default rather than expecting
      an exact match.
"""

import platform
import re
import subprocess

TTL_GUESS_TABLE = [
    (64, "Linux / Unix / macOS"),
    (128, "Windows"),
    (255, "Network device (router/switch) or older Unix"),
]


def get_ttl(ip: str, timeout_ms: int = 1000) -> int:
    """
    Ping a host once and parse the TTL value from the reply.

    Args:
        ip: Target IP address.
        timeout_ms: Ping timeout in milliseconds.

    Returns:
        The observed TTL as an integer, or -1 if it could not be
        determined (host unreachable, ping utility not available, etc.)
    """
    system = platform.system().lower()

    if system == "windows":
        command = ["ping", "-n", "1", "-w", str(timeout_ms), ip]
    else:
        timeout_s = max(1, round(timeout_ms / 1000))
        command = ["ping", "-c", "1", "-W", str(timeout_s), ip]

    try:
        result = subprocess.run(
            command, capture_output=True, text=True,
            timeout=(timeout_ms / 1000) + 1,
        )
        output = result.stdout

        # Works for both "ttl=64" (Linux) and "TTL=128" (Windows)
        match = re.search(r"ttl[=:]\s*(\d+)", output, re.IGNORECASE)
        if match:
            return int(match.group(1))
        return -1
    except Exception:
        return -1


def guess_os_from_ttl(ttl: int) -> str:
    """
    Map an observed TTL value to the closest common OS default.

    Args:
        ttl: The observed TTL value from get_ttl().

    Returns:
        A human-readable OS family guess.
    """
    if ttl <= 0:
        return "Unknown (host did not respond)"

    for default_ttl, os_name in TTL_GUESS_TABLE:
        if ttl <= default_ttl:
            return f"{os_name} (observed TTL={ttl}, likely default={default_ttl})"

    return f"Unknown OS family (observed TTL={ttl})"


if __name__ == "__main__":
    target = input("Enter target IP address: ").strip()
    ttl_value = get_ttl(target)
    print(f"[*] Observed TTL: {ttl_value}")
    print(f"[*] OS Guess: {guess_os_from_ttl(ttl_value)}")
