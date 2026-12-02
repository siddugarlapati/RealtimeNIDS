"""
Deterministic signature-based detection rules.
Detects known attack patterns (port scans, SYN floods, volumetric floods) to correlate with AI anomaly scores.
"""
from typing import Dict, Any, List, Optional
from src.data.features import FlowFeatures


class SignatureRule:
    def __init__(self, name: str, description: str, severity: str, condition_fn):
        self.name = name
        self.description = description
        self.severity = severity
        self.condition_fn = condition_fn

    def evaluate(self, flow: FlowFeatures) -> Optional[Dict[str, Any]]:
        if self.condition_fn(flow):
            return {
                "rule_name": self.name,
                "description": self.description,
                "rule_severity": self.severity,
                "confidence": 1.0,
            }
        return None


class SignatureEngine:
    """Evaluates rule-based attack patterns against flow telemetry."""

    def __init__(self):
        self.rules: List[SignatureRule] = [
            SignatureRule(
                name="syn_flood_pattern",
                description="High-frequency connection attempt with TCP SYN flag indicator",
                severity="HIGH",
                condition_fn=lambda f: (
                    (f.tcp_flags == 2 or f.conn_state in ["S0", "REJ"])
                    and f.fwd_pkt_rate > 50.0
                    and f.bwd_bytes == 0.0
                )
            ),
            SignatureRule(
                name="horizontal_port_scan",
                description="Rapid probe flow with minimal packet size and zero responder bytes",
                severity="MEDIUM",
                condition_fn=lambda f: (
                    f.flow_duration < 0.1
                    and f.flow_bytes < 150.0
                    and f.bwd_bytes == 0.0
                    and f.flow_packet_rate > 20.0
                )
            ),
            SignatureRule(
                name="volumetric_dos_flood",
                description="Abnormally elevated packet frequency indicative of volumetric exhaustion",
                severity="CRITICAL",
                condition_fn=lambda f: (
                    f.flow_packet_rate > 500.0
                    and f.pkt_size_avg < 120.0
                )
            ),
            SignatureRule(
                name="data_exfiltration_pattern",
                description="Substantial forward data burst with asymmetric responder ratio",
                severity="HIGH",
                condition_fn=lambda f: (
                    f.fwd_bytes > 500000.0
                    and f.down_up_ratio < 0.02
                    and f.flow_byte_rate > 100000.0
                )
            ),
        ]

    def evaluate(self, flow: FlowFeatures) -> List[Dict[str, Any]]:
        matches = []
        for rule in self.rules:
            match = rule.evaluate(flow)
            if match:
                matches.append(match)
        return matches
