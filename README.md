# Red Team Assessment — BeCode

Python port scanner built for the BeCode Red vs. Blue CTF project. Discovers live
hosts on the lab network, scans them for open TCP/UDP ports, identifies likely
services, and saves structured results for the reconnaissance report.

> ⚠️ **Authorized lab use only.** The scanner refuses to run against any IP
> outside the ranges defined in `scanner/config.py` (`ALLOWED_NETWORKS`).
> Edit that list to match your lab's Internal Network CIDR before you start.

## Features

- **Host discovery** — ICMP ping sweep across a subnet to find live hosts
- **Two scan types** — TCP Connect (full handshake) and UDP (best-effort, inherently ambiguous)
- **Service name lookup** for common ports
- **Concurrent scanning** (thread pool) so a full port range doesn't take forever
- **Structured output** — every scan saved to `.txt`, `.json`, and `.csv` in `results/`
- **Safety check** — hard-blocks any target outside the authorized lab subnets
- Two interfaces: scripted (argparse flags) and interactive (guided prompts)

## Install

```bash
pip install -r requirements.txt
```

Requires Python 3.9+. Discovery mode shells out to the system `ping` command,
which is preinstalled on virtually every Linux distro and Windows — no extra
setup needed there.

## Usage

**Discover live hosts on the lab subnet:**
```bash
python scanner.py --discover 192.168.20.0/24
```

**Scan a specific target:**
```bash
python scanner.py --target 192.168.20.50 --ports 1-1000 --type connect
python scanner.py --target 192.168.20.50 --ports 22,80,443,8080 --type both
python scanner.py --target 192.168.20.50 --type udp
```

**Interactive mode** (no flags — prompts for everything):
```bash
python scanner.py
```

### Flags

| Flag | Description |
|---|---|
| `--target` | IP or hostname to scan |
| `--ports` | Port range (`1-1000`) or list (`22,80,443`). Omit for common ports only |
| `--type` | `connect`, `udp`, or `both` (default: `connect`) |
| `--discover` | Ping-sweep a CIDR range instead of scanning ports |

## Understanding the scan types

- **TCP Connect** completes a full three-way handshake — reliable, but the
  noisiest option since it's fully logged on the target.
- **UDP** is connectionless, so "open" can't be confirmed with certainty from
  a single probe. `OPEN|FILTERED` means no response came back at all, which
  could mean the port is open (silently discarding the probe) or a firewall
  dropped it — this ambiguity is worth calling out explicitly in your
  reconnaissance report, not treated as a bug.

## Output

Every scan writes three files to `results/`:
```
scan_<target>_<scan_type>_<timestamp>.txt
scan_<target>_<scan_type>_<timestamp>.json
scan_<target>_<scan_type>_<timestamp>.csv
```

## Repo structure

```
.
├── scanner.py              # entry point
├── scanner/
│   ├── cli.py               # argparse + interactive orchestration
│   ├── discovery.py         # ping sweep / host discovery
│   ├── tcp_connect.py       # TCP connect scan
│   ├── udp_scan.py          # UDP scan
│   ├── output.py            # save results to txt/json/csv
│   ├── safety.py            # authorized-network guard rail
│   ├── banner.py
│   └── config.py            # allowed networks, service names, timeouts
├── reports/                 # design / recon / exploitation / defensive-analysis reports
├── captures/                # annotated Wireshark .pcap files
├── results/                 # sample scan output (evidence for your report)
└── requirements.txt
```

## Ethics & scope

This tool must only be run inside the isolated lab VMs against machines you
own or have explicit written authorization to test. Unauthorized scanning is
illegal in most jurisdictions. See `reports/` for full methodology and
findings documentation.
