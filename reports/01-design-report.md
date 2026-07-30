# 01 — Design Report

## Architecture

- Language / libraries used and why (`socket`, `colorama`, `argparse`, `concurrent.futures`)
- Module breakdown: discovery, TCP scan, UDP scan, output, CLI

## Scan types implemented

- TCP Connect — how it works, why chosen
- UDP — how it works, why results are inherently ambiguous

## Wireshark findings (Phase 1)

Answer each of these with your own capture evidence:

1. What protocol is used for network discovery (ARP, ICMP)? What does the traffic pattern look like?
2. What does a connection attempt to an **open** port look like? (TCP handshake)
3. What does a connection attempt to a **closed** port look like? How is it different?
4. Can you spot the scanning pattern? What makes it recognizable as reconnaissance?
5. What defensive indicators would alert a Blue Team to an ongoing scan?

**Include at least one annotated screenshot** from `captures/` showing scanning
traffic vs. legitimate traffic.
