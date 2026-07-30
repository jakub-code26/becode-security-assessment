"""UDP scan — connectionless, so port state has to be inferred.

UDP has no handshake, so results are inherently ambiguous with a single
probe:
  - An ICMP 'port unreachable' comes back        -> CLOSED
  - Any UDP response comes back                  -> OPEN
  - Nothing comes back at all (the common case)   -> OPEN|FILTERED
    (the port may be open and silently discarding an unrecognized empty
    packet, or a firewall may be dropping it — you can't tell which from
    one probe alone, and that ambiguity is worth noting in your report)
"""
import socket


def scan_udp_port(ip: str, port: int, timeout: float = 2.0) -> str:
    """Return 'OPEN', 'CLOSED', 'FILTERED', or 'OPEN|FILTERED' for a UDP port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(b"", (ip, port))
            try:
                s.recvfrom(1024)
                return "OPEN"
            except socket.timeout:
                return "OPEN|FILTERED"
    except ConnectionResetError:
        # Some stacks (notably Windows) raise this on ICMP port-unreachable
        return "CLOSED"
    except OSError as e:
        # Linux commonly surfaces ICMP port-unreachable as ECONNREFUSED (111)
        if getattr(e, "errno", None) == 111:
            return "CLOSED"
        return "FILTERED"
