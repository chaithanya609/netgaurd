"""Network Traffic Monitoring, Simulated Traffic Generator, and Anomaly Detection."""
import csv
from collections import defaultdict
from typing import Dict, List

SUSPICIOUS_PORTS = {21, 23, 135, 139, 445, 3389, 4444, 31337}


def analyze_traffic_flows(flows: List[Dict[str, object]], volume_threshold: int = 500) -> List[Dict[str, object]]:
    src_ports = defaultdict(set)
    src_hits = defaultdict(int)

    for flow in flows:
        src = str(flow["src_ip"])
        src_ports[src].add(int(flow["dst_port"]))
        src_hits[src] += 1

    analyzed: List[Dict[str, object]] = []
    for flow in flows:
        reasons: List[str] = []
        src = str(flow["src_ip"])
        dst_port = int(flow["dst_port"])
        pkt_count = int(flow.get("packet_count", 1))
        flags = str(flow.get("flags", ""))

        if pkt_count >= volume_threshold:
            reasons.append(f"Traffic volume spike ({pkt_count} pkts >= {volume_threshold})")
        if dst_port in SUSPICIOUS_PORTS:
            reasons.append(f"Suspicious port activity ({dst_port})")
        if len(src_ports[src]) >= 5:
            reasons.append(f"Port scan detected ({len(src_ports[src])} distinct ports from {src})")
        if src_hits[src] >= 6 and (dst_port == 22 or "SYN" in flags):
            reasons.append(f"Repeated connection attempts ({src_hits[src]} flows from {src})")

        enriched = dict(flow)
        enriched["anomaly_flag"] = 1 if reasons else 0
        enriched["anomaly_reason"] = "; ".join(reasons)
        analyzed.append(enriched)

    return analyzed


def load_traffic_csv(csv_path: str) -> List[Dict[str, object]]:
    rows: List[Dict[str, object]] = []
    with open(csv_path, "r", encoding="utf-8") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            rows.append({
                "src_ip": row["src_ip"],
                "dst_ip": row["dst_ip"],
                "src_port": int(row["src_port"]),
                "dst_port": int(row["dst_port"]),
                "protocol": row["protocol"],
                "packet_size": int(row["packet_size"]),
                "packet_count": int(row["packet_count"]),
                "flags": row["flags"],
            })
    return rows
