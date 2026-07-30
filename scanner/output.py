"""Persist scan results to disk as txt, json, and csv."""
import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Tuple

ScanResult = Dict[str, object]


def save_results(
    results: List[ScanResult],
    target: str,
    scan_type: str,
    output_dir: str = "results",
) -> Tuple[str, str, str]:
    """Write results in three formats and return their paths."""
    Path(output_dir).mkdir(exist_ok=True)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = Path(output_dir) / f"scan_{target.replace('.', '_')}_{scan_type}_{timestamp}"

    txt_file = f"{base}.txt"
    with open(txt_file, "w") as f:
        f.write("PORT SCAN REPORT\n")
        f.write(f"Target:     {target}\n")
        f.write(f"Scan type:  {scan_type}\n")
        f.write(f"Scanned:    {datetime.now()}\n")
        f.write("-" * 45 + "\n")
        f.write(f"{'PORT':<10}{'SERVICE':<15}{'STATUS'}\n")
        f.write("-" * 45 + "\n")
        for r in results:
            f.write(f"{r['port']:<10}{r['service']:<15}{r['status']}\n")

    json_file = f"{base}.json"
    with open(json_file, "w") as f:
        json.dump(
            {
                "target": target,
                "scan_type": scan_type,
                "timestamp": str(datetime.now()),
                "results": results,
            },
            f,
            indent=2,
        )

    csv_file = f"{base}.csv"
    with open(csv_file, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["port", "service", "status"])
        writer.writeheader()
        writer.writerows(results)

    return txt_file, json_file, csv_file
