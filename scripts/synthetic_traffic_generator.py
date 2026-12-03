"""Safe Synthetic Network Traffic Generator for NetSentinel Lab Testing.

Generates clearly labeled synthetic metadata events (`is_synthetic=True`) for:
  - normal: Baseline HTTPS/TCP/DNS traffic
  - repeated_connections: Repeated connection attempts to a single target
  - port_scan: Multi-port sweep pattern
  - dns_burst: High-frequency / high-entropy DNS queries
  - volume_spike: High packet-rate traffic burst
"""

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import random


def generate_synthetic_events(scenario: str = "all", count: int = 25) -> list[dict]:
    """Return a list of clearly labeled synthetic packet metadata dicts."""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    events: list[dict] = []

    def _add(ev: dict):
        ev["is_synthetic"] = True
        ev["synthetic_scenario"] = scenario
        ev["timestamp"] = ev.get("timestamp", now).isoformat() + "Z"
        events.append(ev)

    if scenario in ("normal", "all"):
        for _ in range(count):
            _add(
                {
                    "src_ip": random.choice(["192.168.1.14", "192.168.1.22"]),
                    "dst_ip": random.choice(["192.168.1.10", "93.184.216.34"]),
                    "src_port": random.randint(40000, 62000),
                    "dst_port": random.choice([443, 80, 53]),
                    "protocol": random.choice(["HTTPS", "TCP", "DNS"]),
                    "packet_size": random.randint(96, 1280),
                    "tcp_flags": "PA",
                    "dns_query": "api.internal.lab" if random.random() < 0.25 else None,
                    "interface_name": "demo-synthetic",
                }
            )

    if scenario in ("port_scan", "all"):
        for port in range(20, 20 + max(14, count)):
            _add(
                {
                    "src_ip": "192.168.1.240",
                    "dst_ip": "192.168.1.10",
                    "src_port": random.randint(50000, 62000),
                    "dst_port": port,
                    "protocol": "TCP",
                    "packet_size": 64,
                    "tcp_flags": "S",
                    "interface_name": "demo-synthetic",
                }
            )

    if scenario in ("dns_burst", "all"):
        for idx in range(max(40, count)):
            _add(
                {
                    "src_ip": "10.0.0.91",
                    "dst_ip": "192.168.1.2",
                    "src_port": random.randint(42000, 60000),
                    "dst_port": 53,
                    "protocol": "DNS",
                    "packet_size": 144,
                    "dns_query": f"q{idx}x8m4k9z2p7v3t1w6b9n2c4h8j3f5.synthetic-lab.invalid",
                    "dns_qtype": "TXT",
                    "interface_name": "demo-synthetic",
                }
            )

    if scenario in ("repeated_connections", "all"):
        for _ in range(max(65, count)):
            _add(
                {
                    "src_ip": "172.16.0.55",
                    "dst_ip": "192.168.1.10",
                    "src_port": random.randint(36000, 64000),
                    "dst_port": 443,
                    "protocol": "HTTPS",
                    "packet_size": 120,
                    "tcp_flags": "S",
                    "interface_name": "demo-synthetic",
                }
            )

    if scenario in ("volume_spike", "all"):
        for _ in range(max(160, count)):
            _add(
                {
                    "src_ip": "192.168.1.175",
                    "dst_ip": "192.168.1.10",
                    "src_port": random.randint(36000, 64000),
                    "dst_port": 8080,
                    "protocol": "TCP",
                    "packet_size": 1400,
                    "tcp_flags": "PA",
                    "interface_name": "demo-synthetic",
                }
            )

    return events


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate labeled synthetic NetSentinel traffic metadata.")
    parser.add_argument(
        "--scenario",
        choices=["all", "normal", "port_scan", "dns_burst", "repeated_connections", "volume_spike"],
        default="all",
    )
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument(
        "--out",
        default="data/sample_data/synthetic_traffic_sample.json",
        help="Output JSON path relative to project root.",
    )
    args = parser.parse_args()

    payload = generate_synthetic_events(args.scenario, args.count)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(f"Wrote {len(payload)} clearly labeled synthetic events to {out_path}")
