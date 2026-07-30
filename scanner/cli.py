"""Command-line interface.

Two ways to run this:
  1. Scripted:    python scanner.py --target 192.168.20.50 --ports 1-1000 --type both
  2. Interactive: python scanner.py   (prompts for everything, like the original script)
"""
import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import List

from colorama import Fore, Style, init

from scanner.banner import print_banner
from scanner.config import ALLOWED_NETWORKS, DISCOVERY_TIMEOUT, SERVICE_NAMES, TCP_TIMEOUT, UDP_TIMEOUT
from scanner.discovery import discover_hosts
from scanner.output import save_results
from scanner.safety import safety_check
from scanner.tcp_connect import scan_tcp_port
from scanner.udp_scan import scan_udp_port

init(autoreset=True)


def parse_ports(port_arg: str) -> List[int]:
    """Parse '1-1000' or '22,80,443' (or a mix) into a list of ints."""
    ports: List[int] = []
    for chunk in port_arg.split(","):
        chunk = chunk.strip()
        if "-" in chunk:
            start, end = chunk.split("-")
            ports.extend(range(int(start), int(end) + 1))
        else:
            ports.append(int(chunk))
    return ports


def run_scan(target: str, ports: List[int], scan_type: str, max_workers: int = 100) -> List[dict]:
    """Run either scan type across all ports concurrently and print live results."""
    scan_fn = scan_tcp_port if scan_type == "connect" else scan_udp_port
    timeout = TCP_TIMEOUT if scan_type == "connect" else UDP_TIMEOUT

    print(Fore.WHITE + "  " + "-" * 50)
    print(Fore.WHITE + Style.BRIGHT + f"  {'PORT':<10}{'SERVICE':<18}{'STATUS'}")
    print(Fore.WHITE + "  " + "-" * 50)

    results = []
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(scan_fn, target, p, timeout): p for p in ports}
        for future in as_completed(futures):
            port = futures[future]
            status = future.result()
            service = SERVICE_NAMES.get(port, "unknown")

            if status != "CLOSED":
                color = Fore.GREEN + Style.BRIGHT if status == "OPEN" else Fore.YELLOW
                print(f"  {port:<10}{service:<18}{color}{status}")

            results.append({"port": port, "service": service, "status": status})

    return sorted(results, key=lambda r: r["port"])


def cmd_discover(args: argparse.Namespace) -> None:
    print(Fore.CYAN + f"\n  Discovering live hosts on {args.discover} ...\n")
    hosts = discover_hosts(args.discover, timeout=DISCOVERY_TIMEOUT)
    if not hosts:
        print(Fore.YELLOW + "  No hosts responded.\n")
        return
    print(Fore.GREEN + Style.BRIGHT + f"  {len(hosts)} host(s) up:")
    for h in hosts:
        print(Fore.WHITE + f"    - {h}")
    print()


def cmd_scan(args: argparse.Namespace) -> None:
    try:
        target = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(Fore.RED + f"\n  [X] Could not resolve '{args.target}'.\n")
        sys.exit(1)

    safety_check(target, ALLOWED_NETWORKS)

    ports = parse_ports(args.ports) if args.ports else list(SERVICE_NAMES.keys())
    scan_types = ["connect", "udp"] if args.type == "both" else [args.type]

    start = datetime.now()
    for st in scan_types:
        print(Fore.CYAN + Style.BRIGHT + f"\n  === {st.upper()} SCAN ===")
        results = run_scan(target, ports, st)

        open_count = sum(1 for r in results if str(r["status"]).startswith("OPEN"))
        txt, json_f, csv_f = save_results(results, target, st)
        print(Fore.CYAN + f"\n  {open_count} open/possibly-open port(s). Saved:")
        for f in (txt, json_f, csv_f):
            print(Fore.WHITE + Style.DIM + f"    - {f}")

    duration = (datetime.now() - start).seconds
    print(Fore.WHITE + Style.BRIGHT + f"\n  Total scan time: {duration}s\n")


def interactive_main() -> None:
    """Fallback interactive flow, close to the original script's UX."""
    print_banner()
    user_input = input(Fore.CYAN + "  Target IP -> " + Style.RESET_ALL).strip()
    try:
        target = socket.gethostbyname(user_input)
    except socket.gaierror:
        print(Fore.RED + f"\n  [X] Could not resolve '{user_input}'.\n")
        sys.exit(1)

    safety_check(target, ALLOWED_NETWORKS)

    print(Fore.YELLOW + f"\n  Target resolved to: {target}")
    if input(Fore.YELLOW + "  Confirm scan? (yes/no) -> " + Style.RESET_ALL).strip().lower() != "yes":
        print(Fore.RED + "\n  Scan cancelled.\n")
        sys.exit(0)

    port_input = input(
        Fore.CYAN + "\n  Port range (e.g. 1-1000, Enter for common ports) -> " + Style.RESET_ALL
    ).strip()
    ports = parse_ports(port_input) if port_input else list(SERVICE_NAMES.keys())

    scan_choice = (
        input(Fore.CYAN + "  Scan type - connect / udp / both -> " + Style.RESET_ALL).strip().lower()
        or "connect"
    )
    scan_types = ["connect", "udp"] if scan_choice == "both" else [scan_choice]

    for st in scan_types:
        print(Fore.CYAN + Style.BRIGHT + f"\n  === {st.upper()} SCAN ===")
        results = run_scan(target, ports, st)
        txt, json_f, csv_f = save_results(results, target, st)
        print(Fore.CYAN + f"\n  Saved: {txt}, {json_f}, {csv_f}")
    print()


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="scanner.py",
        description="BeCode Red Team port scanner - authorized lab use only.",
    )
    parser.add_argument("--target", help="Target IP or hostname")
    parser.add_argument("--ports", help="Port range e.g. 1-1000 or list 22,80,443")
    parser.add_argument("--type", choices=["connect", "udp", "both"], default="connect", help="Scan type")
    parser.add_argument("--discover", metavar="CIDR", help="Ping-sweep a subnet, e.g. 192.168.20.0/24")

    args = parser.parse_args()

    if args.discover:
        print_banner()
        cmd_discover(args)
    elif args.target:
        print_banner()
        cmd_scan(args)
    else:
        interactive_main()


if __name__ == "__main__":
    main()
