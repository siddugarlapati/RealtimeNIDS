"""
Telemetry normalizer for transforming diverse network telemetry sources
(Zeek JSON/TSV, CIC-IDS2017 datasets, Scapy packet aggregates) into standard FlowFeatures.
"""
from typing import Dict, Any, Union
import numpy as np
import pandas as pd
from src.data.features import FlowFeatures, FEATURE_COLUMNS
from src.data.validation import sanitize_float, validate_raw_flow, TelemetryValidationError


class FlowNormalizer:
    """Normalizes raw network records into canonical FlowFeatures vectors."""

    EPSILON_DURATION = 1e-6  # Floor duration to 1 microsecond to prevent zero division
    EPSILON_BYTES = 1.0      # Minimum floor for denominator in down_up_ratio

    @classmethod
    def from_zeek_json(cls, record: Dict[str, Any]) -> FlowFeatures:
        """
        Parses a Zeek JSON conn.log entry.
        Supports both flattened keys ("id.orig_h") and nested keys (record["id"]["orig_h"]).
        """
        is_valid, err = validate_raw_flow(record)
        if not is_valid:
            raise TelemetryValidationError(f"Invalid Zeek record: {err}")

        # Extract connection metadata
        id_obj = record.get("id", {})
        if isinstance(id_obj, dict):
            src_ip = id_obj.get("orig_h") or record.get("id.orig_h")
            src_port = id_obj.get("orig_p") or record.get("id.orig_p")
            dst_ip = id_obj.get("resp_h") or record.get("id.resp_h")
            dst_port = id_obj.get("resp_p") or record.get("id.resp_p")
        else:
            src_ip = record.get("id.orig_h")
            src_port = record.get("id.orig_p")
            dst_ip = record.get("id.resp_h")
            dst_port = record.get("id.resp_p")

        # Duration
        raw_dur = sanitize_float(record.get("duration"), default=cls.EPSILON_DURATION)
        duration = max(raw_dur, cls.EPSILON_DURATION)

        # Bytes and packets
        fwd_bytes = sanitize_float(record.get("orig_bytes"), default=0.0, min_val=0.0)
        bwd_bytes = sanitize_float(record.get("resp_bytes"), default=0.0, min_val=0.0)
        fwd_pkts = sanitize_float(record.get("orig_pkts"), default=1.0, min_val=0.0)
        bwd_pkts = sanitize_float(record.get("resp_pkts"), default=0.0, min_val=0.0)

        total_bytes = fwd_bytes + bwd_bytes
        total_pkts = fwd_pkts + bwd_pkts

        # Rate metrics
        flow_byte_rate = total_bytes / duration
        flow_packet_rate = total_pkts / duration
        pkt_size_avg = total_bytes / max(total_pkts, 1.0)
        down_up_ratio = bwd_bytes / max(fwd_bytes, cls.EPSILON_BYTES)
        fwd_pkt_rate = fwd_pkts / duration
        bwd_pkt_rate = bwd_pkts / duration

        # Protocol & state
        proto = str(record.get("proto", "tcp")).upper()
        service = record.get("service") if record.get("service") != "-" else None
        conn_state = record.get("conn_state") if record.get("conn_state") != "-" else None
        ts = sanitize_float(record.get("ts"), default=None)

        return FlowFeatures(
            flow_duration=float(duration),
            fwd_bytes=float(fwd_bytes),
            bwd_bytes=float(bwd_bytes),
            flow_bytes=float(total_bytes),
            flow_byte_rate=float(flow_byte_rate),
            flow_packet_rate=float(flow_packet_rate),
            pkt_size_avg=float(pkt_size_avg),
            down_up_ratio=float(down_up_ratio),
            fwd_pkt_rate=float(fwd_pkt_rate),
            bwd_pkt_rate=float(bwd_pkt_rate),
            source_ip=str(src_ip) if src_ip else "0.0.0.0",
            destination_ip=str(dst_ip) if dst_ip else "0.0.0.0",
            source_port=int(src_port) if src_port is not None and str(src_port).isdigit() else None,
            destination_port=int(dst_port) if dst_port is not None and str(dst_port).isdigit() else None,
            protocol=proto,
            service=service,
            conn_state=conn_state,
            timestamp=ts,
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> FlowFeatures:
        """
        Normalizes a dictionary that already has flow metrics or standard keys.
        Handles both Zeek keys and extracted flow metric keys.
        """
        if "id.orig_h" in data or ("id" in data and isinstance(data["id"], dict)):
            return cls.from_zeek_json(data)

        # Standard flow features dict
        raw_dur = sanitize_float(data.get("flow_duration") or data.get("duration"), default=cls.EPSILON_DURATION)
        duration = max(raw_dur, cls.EPSILON_DURATION)

        fwd_bytes = sanitize_float(data.get("fwd_bytes") or data.get("orig_bytes"), default=0.0, min_val=0.0)
        bwd_bytes = sanitize_float(data.get("bwd_bytes") or data.get("resp_bytes"), default=0.0, min_val=0.0)
        flow_bytes = sanitize_float(data.get("flow_bytes"), default=fwd_bytes + bwd_bytes, min_val=0.0)

        fwd_pkts = sanitize_float(data.get("fwd_pkt") or data.get("fwd_pkts") or data.get("orig_pkts"), default=1.0)
        bwd_pkts = sanitize_float(data.get("bwd_pkt") or data.get("bwd_pkts") or data.get("resp_pkts"), default=0.0)
        total_pkts = fwd_pkts + bwd_pkts

        flow_byte_rate = sanitize_float(data.get("flow_byte_rate"), default=flow_bytes / duration)
        flow_packet_rate = sanitize_float(data.get("flow_packet_rate"), default=total_pkts / duration)
        pkt_size_avg = sanitize_float(data.get("pkt_size_avg"), default=flow_bytes / max(total_pkts, 1.0))
        down_up_ratio = sanitize_float(data.get("down_up_ratio"), default=bwd_bytes / max(fwd_bytes, cls.EPSILON_BYTES))
        fwd_pkt_rate = sanitize_float(data.get("fwd_pkt_rate"), default=fwd_pkts / duration)
        bwd_pkt_rate = sanitize_float(data.get("bwd_pkt_rate"), default=bwd_pkts / duration)

        return FlowFeatures(
            flow_duration=float(duration),
            fwd_bytes=float(fwd_bytes),
            bwd_bytes=float(bwd_bytes),
            flow_bytes=float(flow_bytes),
            flow_byte_rate=float(flow_byte_rate),
            flow_packet_rate=float(flow_packet_rate),
            pkt_size_avg=float(pkt_size_avg),
            down_up_ratio=float(down_up_ratio),
            fwd_pkt_rate=float(fwd_pkt_rate),
            bwd_pkt_rate=float(bwd_pkt_rate),
            source_ip=str(data.get("source_ip") or data.get("src_ip") or "127.0.0.1"),
            destination_ip=str(data.get("destination_ip") or data.get("dst_ip") or "127.0.0.1"),
            source_port=int(data["source_port"]) if data.get("source_port") is not None else None,
            destination_port=int(data["destination_port"]) if data.get("destination_port") is not None else None,
            protocol=str(data.get("protocol", "TCP")).upper(),
            service=data.get("service"),
            conn_state=data.get("conn_state"),
            tcp_flags=int(data.get("tcp_flags", 0)),
            timestamp=data.get("timestamp"),
        )
