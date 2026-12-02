"""
Unit tests for deterministic signatures, severity assessment, and hybrid detection.
"""
import pytest
from src.data.features import FlowFeatures
from src.detection.signature import SignatureEngine
from src.detection.severity import SeverityAssessor
from src.detection.engine import HybridDetectionEngine


def test_signature_rules():
    engine = SignatureEngine()

    # Port scan flow
    scan_flow = FlowFeatures(
        flow_duration=0.01,
        fwd_bytes=50.0,
        bwd_bytes=0.0,
        flow_bytes=50.0,
        flow_byte_rate=5000.0,
        flow_packet_rate=100.0,
        pkt_size_avg=50.0,
        down_up_ratio=0.0,
        fwd_pkt_rate=100.0,
        bwd_pkt_rate=0.0,
        tcp_flags=2,
    )
    matches = engine.evaluate(scan_flow)
    assert len(matches) > 0
    rule_names = [m["rule_name"] for m in matches]
    assert "horizontal_port_scan" in rule_names


def test_severity_assessment():
    flow = FlowFeatures(
        flow_duration=1.0,
        fwd_bytes=500.0,
        bwd_bytes=1000.0,
        flow_bytes=1500.0,
        flow_byte_rate=1500.0,
        flow_packet_rate=10.0,
        pkt_size_avg=150.0,
        down_up_ratio=2.0,
        fwd_pkt_rate=5.0,
        bwd_pkt_rate=5.0,
    )
    model_res = {
        "is_anomaly": True,
        "anomaly_score": 0.85,
        "model_name": "Isolation Forest",
        "threshold": 0.55,
        "top_contributors": [{"feature": "flow_byte_rate", "deviation_ratio": 3.5, "observed_value": 1500.0}]
    }
    sig_matches = [
        {"rule_name": "syn_flood_pattern", "description": "High rate SYN", "rule_severity": "HIGH"}
    ]

    assessment = SeverityAssessor.assess_severity(flow, model_res, sig_matches)
    assert assessment["severity"] in ["HIGH", "CRITICAL"]
    assert assessment["threat_type"] == "hybrid"
    assert "explanation" in assessment
    assert len(assessment["explanation"]["evidence"]) >= 2
    assert "Recommended Action" in assessment["description"] or "Analyst Recommendation" in assessment["description"]


def test_hybrid_engine_flow_processing():
    engine = HybridDetectionEngine()
    raw = {
        "flow_duration": 0.05,
        "fwd_bytes": 100,
        "bwd_bytes": 0,
        "orig_pkts": 50,
        "resp_pkts": 0,
        "tcp_flags": 2
    }
    result = engine.process_flow(raw)
    assert "flow" in result
    assert "severity" in result
    assert "threat_type" in result
    assert "is_threat" in result
    assert "explanation" in result
