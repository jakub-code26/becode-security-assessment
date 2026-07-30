"""Guard-rails so the scanner only ever targets the authorized lab network."""
import sys
from typing import List

from colorama import Fore, Style


def safety_check(ip: str, allowed_networks: List[str]) -> None:
    """Exit the program if `ip` is not inside one of the allowed prefixes."""
    if not any(ip.startswith(net) for net in allowed_networks):
        print(Fore.RED + Style.BRIGHT + f"\n  [X] BLOCKED - {ip} is outside authorized networks.")
        print(Fore.YELLOW + f"  Allowed: {', '.join(allowed_networks)}")
        print(Fore.WHITE + Style.DIM + "  Scanning unauthorized targets is illegal.\n")
        sys.exit(1)
