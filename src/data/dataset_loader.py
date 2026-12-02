"""
Dataset loader and generator for cybersecurity flow datasets (e.g., CIC-IDS2017).
Provides robust CSV parsing, column normalization, label splitting, and synthetic benchmark fixtures.
"""
import os
from pathlib import Path
from typing import Tuple, Optional, List, Union
import pandas as pd
import numpy as np

from src.data.features import FEATURE_COLUMNS


# Common column mappings from CIC-IDS2017 / 2018 to internal standard
CIC_COLUMN_MAP = {
    'flow duration': 'Flow Duration',
    'tot fwd pkts': 'Tot Fwd Pkts',
    'total fwd packets': 'Tot Fwd Pkts',
    'tot bwd pkts': 'Tot Bwd Pkts',
    'total backward packets': 'Tot Bwd Pkts',
    'totlen fwd pkts': 'TotLen Fwd Pkts',
    'total length of fwd packets': 'TotLen Fwd Pkts',
    'totlen bwd pkts': 'TotLen Bwd Pkts',
    'total length of bwd packets': 'TotLen Bwd Pkts',
    'label': 'Label',
}


def load_cic_dataset(
    csv_path: Union[str, Path],
    sample_size: Optional[int] = None,
    random_seed: int = 42
) -> Tuple[pd.DataFrame, pd.Series]:
    """
    Loads and standardizes a CIC-IDS CSV file.
    Returns:
        X: DataFrame of 10 flow features
        y: Series of binary labels (0 = Benign, 1 = Attack)
    """
    path = Path(csv_path)
    if not path.exists():
        raise FileNotFoundError(f"Dataset file not found at: {path}")

    df = pd.read_csv(path, nrows=sample_size, low_memory=False)

    # Standardize column names (strip whitespace and lowercase for lookup)
    col_lookup = {col.strip().lower(): col for col in df.columns}

    # Find the Label column
    label_col = None
    for cand in ['label', 'labels']:
        if cand in col_lookup:
            label_col = col_lookup[cand]
            break

    if not label_col:
        raise ValueError("Could not find a 'Label' column in dataset.")

    # Clean and binarize labels
    y_raw = df[label_col].astype(str).str.strip().str.lower()
    y = (y_raw != 'benign').astype(int)

    # Convert numeric columns
    features = extract_cic_features(df)
    return features, y


def extract_cic_features(df: pd.DataFrame) -> pd.DataFrame:
    """Extracts the 10 canonical features from a CIC-IDS dataframe."""
    df_clean = df.copy()
    col_lookup = {col.strip().lower(): col for col in df_clean.columns}

    # Duration: CIC is usually in microseconds, convert to seconds
    dur_col = col_lookup.get('flow duration')
    if dur_col:
        duration = pd.to_numeric(df_clean[dur_col], errors='coerce').fillna(1.0) / 1e6
    else:
        duration = pd.Series(1.0, index=df_clean.index)
    duration = duration.replace(0, 1e-6).clip(lower=1e-6)

    # Forward / backward packets
    fwd_p_col = col_lookup.get('tot fwd pkts') or col_lookup.get('total fwd packets')
    bwd_p_col = col_lookup.get('tot bwd pkts') or col_lookup.get('total backward packets')
    fwd_pkts = pd.to_numeric(df_clean[fwd_p_col], errors='coerce').fillna(1.0) if fwd_p_col else pd.Series(1.0, index=df_clean.index)
    bwd_pkts = pd.to_numeric(df_clean[bwd_p_col], errors='coerce').fillna(0.0) if bwd_p_col else pd.Series(0.0, index=df_clean.index)

    # Forward / backward bytes
    fwd_b_col = col_lookup.get('totlen fwd pkts') or col_lookup.get('total length of fwd packets')
    bwd_b_col = col_lookup.get('totlen bwd pkts') or col_lookup.get('total length of bwd packets')
    fwd_bytes = pd.to_numeric(df_clean[fwd_b_col], errors='coerce').fillna(0.0) if fwd_b_col else pd.Series(0.0, index=df_clean.index)
    bwd_bytes = pd.to_numeric(df_clean[bwd_b_col], errors='coerce').fillna(0.0) if bwd_b_col else pd.Series(0.0, index=df_clean.index)

    # Derived
    flow_bytes = fwd_bytes + bwd_bytes
    flow_packets = fwd_pkts + bwd_pkts
    flow_byte_rate = (flow_bytes / duration).clip(upper=1e9)
    flow_packet_rate = (flow_packets / duration).clip(upper=1e7)
    pkt_size_avg = (flow_bytes / flow_packets.replace(0, 1)).clip(upper=65535)
    down_up_ratio = (bwd_bytes / fwd_bytes.replace(0, 1e-6)).clip(upper=1e4)
    fwd_pkt_rate = (fwd_pkts / duration).clip(upper=1e7)
    bwd_pkt_rate = (bwd_pkts / duration).clip(upper=1e7)

    features = pd.DataFrame({
        'flow_duration': duration,
        'fwd_bytes': fwd_bytes,
        'bwd_bytes': bwd_bytes,
        'flow_bytes': flow_bytes,
        'flow_byte_rate': flow_byte_rate,
        'flow_packet_rate': flow_packet_rate,
        'pkt_size_avg': pkt_size_avg,
        'down_up_ratio': down_up_ratio,
        'fwd_pkt_rate': fwd_pkt_rate,
        'bwd_pkt_rate': bwd_pkt_rate,
    })

    # Replace infinities and NaNs
    features = features.replace([np.inf, -np.inf], np.nan).fillna(0.0)
    return features[FEATURE_COLUMNS]


def generate_synthetic_benchmark(
    n_benign: int = 2000,
    n_attack: int = 500,
    random_seed: int = 42
) -> Tuple[pd.DataFrame, pd.Series]:
    """
    Generates realistic benign and anomalous network telemetry matching CIC-IDS2017 distributions.
    Used for unit testing, CI evaluation, and sample mode.
    """
    np.random.seed(random_seed)

    # 1. Benign Traffic (typical web/DNS/SSH/API flows)
    # Lognormal durations, moderate byte counts, balanced down/up ratio
    b_dur = np.random.lognormal(mean=0.2, sigma=1.0, size=n_benign).clip(0.001, 300.0)
    b_fwd_pkts = np.random.geometric(p=0.2, size=n_benign).clip(1, 100)
    b_bwd_pkts = np.random.geometric(p=0.15, size=n_benign).clip(0, 200)
    b_fwd_bytes = b_fwd_pkts * np.random.uniform(40, 1200, size=n_benign)
    b_bwd_bytes = b_bwd_pkts * np.random.uniform(40, 1460, size=n_benign)

    b_total_bytes = b_fwd_bytes + b_bwd_bytes
    b_total_pkts = b_fwd_pkts + b_bwd_pkts
    b_byte_rate = b_total_bytes / b_dur
    b_pkt_rate = b_total_pkts / b_dur
    b_pkt_avg = b_total_bytes / b_total_pkts
    b_ratio = b_bwd_bytes / np.maximum(b_fwd_bytes, 1.0)
    b_fwd_pkt_rate = b_fwd_pkts / b_dur
    b_bwd_pkt_rate = b_bwd_pkts / b_dur

    df_benign = pd.DataFrame({
        'flow_duration': b_dur,
        'fwd_bytes': b_fwd_bytes,
        'bwd_bytes': b_bwd_bytes,
        'flow_bytes': b_total_bytes,
        'flow_byte_rate': b_byte_rate,
        'flow_packet_rate': b_pkt_rate,
        'pkt_size_avg': b_pkt_avg,
        'down_up_ratio': b_ratio,
        'fwd_pkt_rate': b_fwd_pkt_rate,
        'bwd_pkt_rate': b_bwd_pkt_rate,
    })

    # 2. Attack Traffic:
    # Port scans (very short, 1 pkt, 0 bwd), DoS (huge packet rate, small sizes), Exfiltration (huge fwd bytes)
    scan_count = n_attack // 3
    dos_count = n_attack // 3
    exfil_count = n_attack - scan_count - dos_count

    # Scan
    s_dur = np.random.uniform(0.0001, 0.05, size=scan_count)
    s_fwd_pkts = np.ones(scan_count)
    s_bwd_pkts = np.zeros(scan_count)
    s_fwd_bytes = np.random.uniform(40, 60, size=scan_count)
    s_bwd_bytes = np.zeros(scan_count)

    # DoS
    d_dur = np.random.uniform(0.01, 2.0, size=dos_count)
    d_fwd_pkts = np.random.uniform(500, 5000, size=dos_count)
    d_bwd_pkts = np.zeros(dos_count)
    d_fwd_bytes = d_fwd_pkts * np.random.uniform(40, 64, size=dos_count)
    d_bwd_bytes = np.zeros(dos_count)

    # Exfiltration
    e_dur = np.random.uniform(1.0, 10.0, size=exfil_count)
    e_fwd_pkts = np.random.uniform(1000, 10000, size=exfil_count)
    e_bwd_pkts = np.random.uniform(10, 50, size=exfil_count)
    e_fwd_bytes = e_fwd_pkts * 1460.0
    e_bwd_bytes = e_bwd_pkts * 64.0

    a_dur = np.concatenate([s_dur, d_dur, e_dur])
    a_fwd_bytes = np.concatenate([s_fwd_bytes, d_fwd_bytes, e_fwd_bytes])
    a_bwd_bytes = np.concatenate([s_bwd_bytes, d_bwd_bytes, e_bwd_bytes])
    a_fwd_pkts = np.concatenate([s_fwd_pkts, d_fwd_pkts, e_fwd_pkts])
    a_bwd_pkts = np.concatenate([s_bwd_pkts, d_bwd_pkts, e_bwd_pkts])

    a_total_bytes = a_fwd_bytes + a_bwd_bytes
    a_total_pkts = a_fwd_pkts + a_bwd_pkts
    a_byte_rate = a_total_bytes / a_dur
    a_pkt_rate = a_total_pkts / a_dur
    a_pkt_avg = a_total_bytes / np.maximum(a_total_pkts, 1.0)
    a_ratio = a_bwd_bytes / np.maximum(a_fwd_bytes, 1.0)
    a_fwd_pkt_rate = a_fwd_pkts / a_dur
    a_bwd_pkt_rate = a_bwd_pkts / a_dur

    df_attack = pd.DataFrame({
        'flow_duration': a_dur,
        'fwd_bytes': a_fwd_bytes,
        'bwd_bytes': a_bwd_bytes,
        'flow_bytes': a_total_bytes,
        'flow_byte_rate': a_byte_rate,
        'flow_packet_rate': a_pkt_rate,
        'pkt_size_avg': a_pkt_avg,
        'down_up_ratio': a_ratio,
        'fwd_pkt_rate': a_fwd_pkt_rate,
        'bwd_pkt_rate': a_bwd_pkt_rate,
    })

    X = pd.concat([df_benign, df_attack], ignore_index=True)
    y = pd.Series([0] * n_benign + [1] * n_attack, name="label")

    # Shuffle
    idx = np.random.permutation(len(X))
    return X.iloc[idx].reset_index(drop=True), y.iloc[idx].reset_index(drop=True)
