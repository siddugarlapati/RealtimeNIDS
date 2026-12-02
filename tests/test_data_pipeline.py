"""
Unit tests for data validation, normalization, and feature extraction.
"""
import pytest
from src.data.features import FlowFeatures, FEATURE_COLUMNS
from src.data.validation import validate_raw_flow, sanitize_float, TelemetryValidationError
from src.data.normalizer import FlowNormalizer


def test_sanitize_float():
    assert sanitize_float("12.5") == 12.5
    assert sanitize_float("-") == 0.0
    assert sanitize_float(None, default=1.0) == 1.0
    assert sanitize_float("invalid", default=5.0) == 5.0
    assert sanitize_float(float("inf"), default=0.0) == 0.0
    assert sanitize_float(float("nan"), default=0.0) == 0.0
    assert sanitize_float(-5.0, min_val=0.0) == 0.0


def test_validate_raw_flow():
    valid_record = {"duration": "1.5", "orig_bytes": "500", "resp_bytes": "1000"}
    is_valid, err = validate_raw_flow(valid_record)
    assert is_valid is True
    assert err is None

    empty_record = {}
    is_valid, err = validate_raw_flow(empty_record)
    assert is_valid is False

    invalid_dur = {"duration": "-10.0"}
    is_valid, err = validate_raw_flow(invalid_dur)
    assert is_valid is False


def test_zeek_json_normalization():
    zeek_raw = {
        "ts": 1718000000.123,
        "uid": "CHzSZ2354fs",
        "id.orig_h": "192.168.1.50",
        "id.orig_p": 49152,
        "id.resp_h": "104.244.42.1",
        "id.resp_p": 443,
        "proto": "tcp",
        "service": "ssl",
        "duration": "0.25",
        "orig_bytes": "1200",
        "resp_bytes": "4800",
        "conn_state": "SF",
        "orig_pkts": "8",
        "resp_pkts": "12",
    }
    flow = FlowNormalizer.from_zeek_json(zeek_raw)

    assert isinstance(flow, FlowFeatures)
    assert flow.source_ip == "192.168.1.50"
    assert flow.destination_ip == "104.244.42.1"
    assert flow.source_port == 49152
    assert flow.destination_port == 443
    assert flow.protocol == "TCP"
    assert flow.flow_duration == 0.25
    assert flow.flow_bytes == 6000.0
    assert flow.flow_byte_rate == 6000.0 / 0.25
    assert flow.flow_packet_rate == 20.0 / 0.25
    assert flow.down_up_ratio == 4800.0 / 1200.0

    vec = flow.to_vector()
    assert len(vec) == 10
    assert len(vec) == len(FEATURE_COLUMNS)


def test_zero_duration_fallback():
    raw = {
        "duration": "0.0",
        "orig_bytes": "100",
        "resp_bytes": "0",
        "orig_pkts": "1",
        "resp_pkts": "0"
    }
    flow = FlowNormalizer.from_dict(raw)
    assert flow.flow_duration >= 1e-6
    assert flow.flow_byte_rate > 0
    assert not float("inf") == flow.flow_byte_rate
