"""Host discovery — ping sweep across a subnet to find live hosts.

This is what maps the network *before* port scanning: the spec asks the
Red Team to "perform network discovery to map active hosts" separately
from probing individual ports on a single target.
"""
import ipaddress
import platform
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List


def _ping_once(ip: str, timeout: float = 1.0) -> bool:
    """Send a single ICMP echo request using the OS ping utility.

    Uses the system `ping` binary rather than a raw ICMP socket, so no
    root/administrator privileges are required on either Linux or Windows.
    """
    system = platform.system().lower()
    if system == "windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip]
    else:
        cmd = ["ping", "-c", "1", "-W", str(int(timeout)), ip]

    try:
        result = subprocess.run(
            cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout + 1
        )
        return result.returncode == 0
    except subprocess.TimeoutExpired:
        return False
    except FileNotFoundError:
        raise RuntimeError(
            "The 'ping' command is not available on this system. "
            "Install it (e.g. `apt install iputils-ping` on Debian/Ubuntu) to use discovery."
        )


def discover_hosts(network: str, timeout: float = 1.0, max_workers: int = 50) -> List[str]:
    """Ping-sweep a subnet (e.g. '192.168.20.0/24') and return live hosts, sorted."""
    net = ipaddress.ip_network(network, strict=False)
    live_hosts: List[str] = []

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(_ping_once, str(ip), timeout): str(ip) for ip in net.hosts()}
        for future in as_completed(futures):
            ip = futures[future]
            if future.result():
                live_hosts.append(ip)

    return sorted(live_hosts, key=lambda x: tuple(int(p) for p in x.split(".")))
