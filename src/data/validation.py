"""
Validation utilities for incoming network telemetry and flow records.
Rejects malformed JSON, out-of-range metrics, and incompatible schemas.
"""
import math
from typing import Dict, Any, Tuple, Optional


class TelemetryValidationError(ValueError):
    """Raised when telemetry payload fails structural or numerical validation."""
    pass


def validate_raw_flow(raw: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """
    Validates a raw flow dictionary before normalization.
    Returns (True, None) if valid, or (False, reason) if invalid.
    """
    if not isinstance(raw, dict):
        return False, "Raw flow must be a dictionary"

    if not raw:
        return False, "Raw flow cannot be empty"

    # Check for duration if present
    if "duration" in raw and raw["duration"] is not None:
        try:
            dur = float(raw["duration"])
            if math.isnan(dur) or math.isinf(dur) or dur < 0:
                return False, f"Invalid duration value: {dur}"
        except (ValueError, TypeError):
            return False, f"Unparseable duration value: {raw['duration']}"

    # Check for negative bytes or packets if present
    for byte_field in ["orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts", "fwd_bytes", "bwd_bytes"]:
        if byte_field in raw and raw[byte_field] is not None:
            try:
                val = float(raw[byte_field])
                if math.isnan(val) or math.isinf(val) or val < 0:
                    return False, f"Invalid value for {byte_field}: {val}"
            except (ValueError, TypeError):
                # Non-numeric string like '-' (common in Zeek for missing) is acceptable, normalizer handles it
                pass

    return True, None


def sanitize_float(val: Any, default: float = 0.0, min_val: Optional[float] = None, max_val: Optional[float] = None) -> float:
    """Safely coerces a value to float, handling nulls, strings, infinities, and NaNs."""
    if val is None or val == "-" or val == "":
        res = default
    else:
        try:
            res = float(val)
            if math.isnan(res) or math.isinf(res):
                res = default
        except (ValueError, TypeError):
            res = default

    if min_val is not None and res < min_val:
        res = min_val
    if max_val is not None and res > max_val:
        res = max_val
    return res
