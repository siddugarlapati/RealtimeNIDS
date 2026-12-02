"""
Backward-compatible DetectionEngine maintaining the original RealTimeNIDS API
while utilizing calibrated Isolation Forest models and explainable scoring.
"""
import os
import joblib
import numpy as np
import pandas as pd
from pathlib import Path

from src.data.features import FEATURE_COLUMNS
from src.models.isolation_forest import IsolationForestAnomalyDetector


class DetectionEngine:
    """DetectionEngine maintaining backwards compatibility with RealTimeNIDS."""

    def __init__(self, model_path: str = None):
        base_dir = Path(__file__).resolve().parent.parent.parent
        self.model_path = Path(model_path) if model_path else base_dir / 'models' / 'isolation_forest.joblib'

        if self.model_path.exists():
            payload = joblib.load(str(self.model_path))
            if isinstance(payload, dict) and "model" in payload:
                self.detector_wrapper = IsolationForestAnomalyDetector.load(self.model_path)
                self.anomaly_detector = self.detector_wrapper.model
                self.threshold = getattr(self.detector_wrapper, "raw_threshold", -0.5256)
            else:
                self.anomaly_detector = payload
                self.detector_wrapper = None
                self.threshold = -0.5256
        else:
            self.anomaly_detector = None
            self.detector_wrapper = None
            self.threshold = -0.5256

        self.signature_rules = self.load_signature_rules()

    @staticmethod
    def load_signature_rules():
        return {
            'syn_flood': {
                'condition': lambda features: (
                    (features.get('tcp_flags') == 2 or features.get('tcp_flags') == '2') and
                    features.get('packet_rate', features.get('flow_packet_rate', 0)) > 100
                )
            },
            'port_scan': {
                'condition': lambda features: (
                    features.get('packet_size', features.get('pkt_size_avg', 0)) < 100 and
                    features.get('packet_rate', features.get('flow_packet_rate', 0)) > 50
                )
            }
        }

    def detect_threats(self, features):
        threats = []

        # 1. Signature-based detection
        for rule_name, rule in self.signature_rules.items():
            try:
                if rule['condition'](features):
                    threats.append({
                        'type': 'signature',
                        'rule': rule_name,
                        'confidence': 1.0
                    })
            except Exception:
                pass

        # 2. Anomaly-based detection
        if self.detector_wrapper:
            try:
                vec = {
                    col: float(features.get(col, 0.0)) for col in FEATURE_COLUMNS
                }
                res = self.detector_wrapper.predict_sample(vec)
                if res['is_anomaly']:
                    threats.append({
                        'type': 'anomaly',
                        'score': res['anomaly_metric'],
                        'confidence': res['anomaly_score'],
                        'top_contributors': res.get('top_contributors', [])
                    })
            except Exception:
                pass
        elif self.anomaly_detector:
            try:
                feature_vectors = pd.DataFrame([{
                    'flow_duration': float(features.get('flow_duration', 1.0)),
                    'fwd_bytes': float(features.get('fwd_bytes', 0)),
                    'bwd_bytes': float(features.get('bwd_bytes', 0)),
                    'flow_bytes': float(features.get('flow_bytes', 0)),
                    'flow_byte_rate': float(features.get('flow_byte_rate', 0)),
                    'flow_packet_rate': float(features.get('flow_packet_rate', 0)),
                    'pkt_size_avg': float(features.get('pkt_size_avg', 0)),
                    'down_up_ratio': float(features.get('down_up_ratio', 0)),
                    'fwd_pkt_rate': float(features.get('fwd_pkt_rate', 0)),
                    'bwd_pkt_rate': float(features.get('bwd_pkt_rate', 0))
                }])
                anomaly_score = self.anomaly_detector.score_samples(feature_vectors)[0]
                if anomaly_score < self.threshold:
                    threats.append({
                        'type': 'anomaly',
                        'score': float(anomaly_score),
                        'confidence': min(1.0, abs(float(anomaly_score)))
                    })
            except Exception:
                pass

        return threats
