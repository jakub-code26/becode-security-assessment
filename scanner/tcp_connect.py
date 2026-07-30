"""TCP Connect scan — completes the full three-way handshake.

Reliable and doesn't need raw sockets or root, but it's the noisiest scan
type: it fully establishes and logs a connection on the target.
"""
import socket


def scan_tcp_port(ip: str, port: int, timeout: float = 3.0) -> str:
    """Return 'OPEN', 'CLOSED', or 'FILTERED' for a single TCP port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            result = s.connect_ex((ip, port))
            return "OPEN" if result == 0 else "CLOSED"
    except socket.timeout:
        return "FILTERED"
    except OSError:
        return "FILTERED"
