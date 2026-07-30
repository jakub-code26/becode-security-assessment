"""Central configuration for the scanner."""
from typing import Dict, List

# Edit this list to match your lab's Internal Network CIDR(s).
# The scanner refuses to touch anything outside these prefixes.
ALLOWED_NETWORKS: List[str] = ["192.168.20.", "192.168.128."]

SERVICE_NAMES: Dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 135: "RPC",
    139: "NetBIOS", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt",
    8443: "HTTPS-Alt", 27017: "MongoDB",
}

TCP_TIMEOUT: float = 3.0
UDP_TIMEOUT: float = 2.0
DISCOVERY_TIMEOUT: float = 1.0
