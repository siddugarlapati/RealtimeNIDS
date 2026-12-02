"""
Feature schema definitions and data structures for AI-IDS.
Maintains identical feature names, ordering, and units between training and inference.
"""
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field

SCHEMA_VERSION = "2.0.0"

# Strict 10-feature vector expected by Isolation Forest & Deep Autoencoder
FEATURE_COLUMNS: List[str] = [
    "flow_duration",
    "fwd_bytes",
    "bwd_bytes",
    "flow_bytes",
    "flow_byte_rate",
    "flow_packet_rate",
    "pkt_size_avg",
    "down_up_ratio",
    "fwd_pkt_rate",
    "bwd_pkt_rate",
]

# Baseline human-readable feature descriptions and typical benign units
FEATURE_METADATA: Dict[str, Dict[str, Any]] = {
    "flow_duration": {"unit": "seconds", "desc": "Total active duration of the network flow"},
    "fwd_bytes": {"unit": "bytes", "desc": "Payload bytes transmitted from origin to responder"},
    "bwd_bytes": {"unit": "bytes", "desc": "Payload bytes transmitted from responder to origin"},
    "flow_bytes": {"unit": "bytes", "desc": "Total bidirectional bytes"},
    "flow_byte_rate": {"unit": "bytes/sec", "desc": "Data transfer rate across flow duration"},
    "flow_packet_rate": {"unit": "packets/sec", "desc": "Packet frequency across flow duration"},
    "pkt_size_avg": {"unit": "bytes/pkt", "desc": "Mean packet size in flow"},
    "down_up_ratio": {"unit": "ratio", "desc": "Ratio of incoming responder bytes to outgoing origin bytes"},
    "fwd_pkt_rate": {"unit": "packets/sec", "desc": "Originator packet transmission rate"},
    "bwd_pkt_rate": {"unit": "packets/sec", "desc": "Responder packet transmission rate"},
}


class FlowFeatures(BaseModel):
    flow_duration: float = Field(ge=1e-6, description="Flow duration in seconds (min 1 microsecond)")
    fwd_bytes: float = Field(ge=0.0)
    bwd_bytes: float = Field(ge=0.0)
    flow_bytes: float = Field(ge=0.0)
    flow_byte_rate: float = Field(ge=0.0)
    flow_packet_rate: float = Field(ge=0.0)
    pkt_size_avg: float = Field(ge=0.0)
    down_up_ratio: float = Field(ge=0.0)
    fwd_pkt_rate: float = Field(ge=0.0)
    bwd_pkt_rate: float = Field(ge=0.0)

    # Optional network context for correlation and display (NOT passed to ML model)
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = "TCP"
    service: Optional[str] = None
    conn_state: Optional[str] = None
    tcp_flags: Optional[int] = 0
    timestamp: Optional[float] = None

    def to_vector(self) -> List[float]:
        """Returns the ordered 10-feature vector for model inference."""
        return [getattr(self, col) for col in FEATURE_COLUMNS]

    def to_dict_features(self) -> Dict[str, float]:
        """Returns dictionary of ML feature values."""
        return {col: float(getattr(self, col)) for col in FEATURE_COLUMNS}
