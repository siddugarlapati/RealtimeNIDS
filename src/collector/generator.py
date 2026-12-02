"""
Realistic Sample Telemetry Generator for AI-IDS.
Enables offline development and demonstration by generating a continuous or batched
stream of benign network flows interspersed with realistic cyber threats.
"""
import random
import time
from typing import Dict, Any, Generator
from src.data.features import FlowFeatures

BENIGN_SERVICES = ["HTTP", "HTTPS", "DNS", "SSH", "NTP", "TLS"]
COMMON_INTERNAL_IPS = [f"192.168.1.{i}" for i in range(10, 80)]
COMMON_EXTERNAL_IPS = [
    "142.250.190.46", "151.101.1.140", "104.244.42.1",
    "13.107.42.14", "20.112.52.29", "8.8.8.8", "1.1.1.1"
]


class SampleTelemetryGenerator:
    """Generates continuous or discrete realistic network flow records."""

    @classmethod
    def generate_flow(cls, anomaly_probability: float = 0.15) -> Dict[str, Any]:
        """Generates a single synthetic flow record."""
        is_threat = random.random() < anomaly_probability

        if is_threat:
            threat_type = random.choice(["port_scan", "dos_flood", "exfil", "syn_flood"])
            return cls._generate_threat_flow(threat_type)
        else:
            return cls._generate_benign_flow()

    @classmethod
    def _generate_benign_flow(cls) -> Dict[str, Any]:
        duration = random.uniform(0.01, 15.0)
        fwd_pkts = random.randint(2, 60)
        bwd_pkts = random.randint(2, 100)
        fwd_bytes = fwd_pkts * random.randint(40, 1400)
        bwd_bytes = bwd_pkts * random.randint(40, 1460)

        total_bytes = fwd_bytes + bwd_bytes
        total_pkts = fwd_pkts + bwd_pkts

        src_ip = random.choice(COMMON_INTERNAL_IPS)
        dst_ip = random.choice(COMMON_EXTERNAL_IPS)
        proto = "TCP" if random.random() > 0.1 else "UDP"
        service = random.choice(BENIGN_SERVICES)

        return {
            "flow_duration": round(duration, 4),
            "fwd_bytes": float(fwd_bytes),
            "bwd_bytes": float(bwd_bytes),
            "flow_bytes": float(total_bytes),
            "flow_byte_rate": round(total_bytes / duration, 2),
            "flow_packet_rate": round(total_pkts / duration, 2),
            "pkt_size_avg": round(total_bytes / total_pkts, 2),
            "down_up_ratio": round(bwd_bytes / max(fwd_bytes, 1.0), 3),
            "fwd_pkt_rate": round(fwd_pkts / duration, 2),
            "bwd_pkt_rate": round(bwd_pkts / duration, 2),
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": random.randint(1024, 65535),
            "destination_port": random.choice([80, 443, 53, 22, 123]),
            "protocol": proto,
            "service": service,
            "conn_state": "SF",
            "tcp_flags": 0,
            "timestamp": time.time(),
        }

    @classmethod
    def _generate_threat_flow(cls, threat_type: str) -> Dict[str, Any]:
        src_ip = f"10.0.0.{random.randint(100, 250)}"
        dst_ip = random.choice(COMMON_INTERNAL_IPS)

        if threat_type == "port_scan":
            duration = random.uniform(0.001, 0.05)
            fwd_pkts = 1
            bwd_pkts = 0
            fwd_bytes = random.randint(40, 60)
            bwd_bytes = 0
            tcp_flags = 2  # SYN
            conn_state = "S0"
            dst_port = random.randint(20, 10000)
        elif threat_type == "syn_flood":
            duration = random.uniform(0.05, 0.5)
            fwd_pkts = random.randint(100, 600)
            bwd_pkts = 0
            fwd_bytes = fwd_pkts * 54
            bwd_bytes = 0
            tcp_flags = 2  # SYN
            conn_state = "S0"
            dst_port = 80
        elif threat_type == "dos_flood":
            duration = random.uniform(0.1, 1.0)
            fwd_pkts = random.randint(800, 3000)
            bwd_pkts = 0
            fwd_bytes = fwd_pkts * 64
            bwd_bytes = 0
            tcp_flags = 0
            conn_state = "REJ"
            dst_port = 443
        else:  # exfiltration
            duration = random.uniform(1.0, 5.0)
            fwd_pkts = random.randint(500, 2000)
            bwd_pkts = 10
            fwd_bytes = fwd_pkts * 1460
            bwd_bytes = 640
            tcp_flags = 16  # ACK
            conn_state = "SF"
            dst_port = 8080

        total_bytes = fwd_bytes + bwd_bytes
        total_pkts = fwd_pkts + bwd_pkts

        return {
            "flow_duration": round(duration, 4),
            "fwd_bytes": float(fwd_bytes),
            "bwd_bytes": float(bwd_bytes),
            "flow_bytes": float(total_bytes),
            "flow_byte_rate": round(total_bytes / duration, 2),
            "flow_packet_rate": round(total_pkts / duration, 2),
            "pkt_size_avg": round(total_bytes / total_pkts, 2),
            "down_up_ratio": round(bwd_bytes / max(fwd_bytes, 1.0), 3),
            "fwd_pkt_rate": round(fwd_pkts / duration, 2),
            "bwd_pkt_rate": round(bwd_pkts / duration, 2),
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": random.randint(1024, 65535),
            "destination_port": dst_port,
            "protocol": "TCP",
            "service": "UNKNOWN",
            "conn_state": conn_state,
            "tcp_flags": tcp_flags,
            "timestamp": time.time(),
        }
