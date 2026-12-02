"""
Unified Hybrid Detection Engine for AI-IDS.
Coordinates feature normalization, active ML anomaly detection (Isolation Forest / Autoencoder),
deterministic signature matching, and explainable severity assessment.
"""
import logging
from pathlib import Path
from typing import Dict, Any, List, Optional, Union
import numpy as np

from src.config import settings
from src.data.features import FlowFeatures, SCHEMA_VERSION
from src.data.normalizer import FlowNormalizer
from src.models.isolation_forest import IsolationForestAnomalyDetector
from src.models.autoencoder import AutoencoderAnomalyDetector
from src.detection.signature import SignatureEngine
from src.detection.severity import SeverityAssessor

logger = logging.getLogger("ai_ids.engine")


class HybridDetectionEngine:
    """Production detection engine integrating AI anomaly detection and signature rules."""

    def __init__(
        self,
        model_type: Optional[str] = None,
        model_path: Optional[str] = None
    ):
        self.active_model_type = model_type or settings.DEFAULT_MODEL
        self.signature_engine = SignatureEngine()
        self.active_model = None
        self.model_metadata: Dict[str, Any] = {}

        self._load_active_model(model_path)

    def _load_active_model(self, custom_path: Optional[str] = None):
        """Loads configured model checkpoint from disk."""
        try:
            if self.active_model_type == "autoencoder":
                p = custom_path or settings.AUTOENCODER_MODEL_PATH
                resolved = settings.resolve_path(p)
                if resolved.exists():
                    self.active_model = AutoencoderAnomalyDetector.load(resolved)
                    logger.info("Loaded PyTorch Autoencoder model from %s", resolved)
                else:
                    logger.warning("Autoencoder checkpoint not found at %s. Falling back to untrained instance.", resolved)
                    self.active_model = AutoencoderAnomalyDetector()
            else:
                p = custom_path or settings.IFOREST_MODEL_PATH
                resolved = settings.resolve_path(p)
                if resolved.exists():
                    self.active_model = IsolationForestAnomalyDetector.load(resolved)
                    logger.info("Loaded Isolation Forest model from %s", resolved)
                else:
                    logger.warning("Isolation Forest checkpoint not found at %s. Falling back to untrained instance.", resolved)
                    self.active_model = IsolationForestAnomalyDetector()

            self.model_metadata = {
                "active_model_type": self.active_model_type,
                "schema_version": SCHEMA_VERSION,
                "is_fitted": getattr(self.active_model, "is_fitted", False),
                "threshold": getattr(self.active_model, "raw_threshold", getattr(self.active_model, "threshold", None))
            }
        except Exception as e:
            logger.error("Failed to load active model: %s", e)
            self.active_model = None

    def switch_model(self, model_type: str, model_path: Optional[str] = None) -> bool:
        """Dynamically switches active model between Isolation Forest and Autoencoder."""
        if model_type not in ["isolation_forest", "autoencoder"]:
            raise ValueError(f"Unsupported model type: {model_type}")

        self.active_model_type = model_type
        self._load_active_model(model_path)
        return self.active_model is not None and getattr(self.active_model, "is_fitted", False)

    def process_flow(self, raw_data: Union[Dict[str, Any], FlowFeatures]) -> Dict[str, Any]:
        """
        Executes end-to-end detection on a flow record:
        1. Normalization & validation
        2. ML Anomaly scoring
        3. Signature rule matching
        4. Severity and explainability assessment
        """
        if isinstance(raw_data, FlowFeatures):
            flow = raw_data
        else:
            flow = FlowNormalizer.from_dict(raw_data)

        # 1. Run AI Anomaly Inference
        if self.active_model and getattr(self.active_model, "is_fitted", False):
            vector = flow.to_vector()
            model_res = self.active_model.predict_sample(vector)
        else:
            model_res = {
                "is_anomaly": False,
                "anomaly_score": 0.0,
                "threshold": 0.5,
                "model_name": "Unfitted / Inactive",
                "top_contributors": []
            }

        # 2. Run Signature Rules
        sig_matches = self.signature_engine.evaluate(flow)

        # 3. Assess Severity & Synthesize Explanations
        assessment = SeverityAssessor.assess_severity(flow, model_res, sig_matches)

        is_threat = model_res.get("is_anomaly", False) or len(sig_matches) > 0

        return {
            "flow": flow,
            "is_anomaly": model_res.get("is_anomaly", False),
            "anomaly_score": model_res.get("anomaly_score", 0.0),
            "is_threat": is_threat,
            "severity": assessment["severity"],
            "threat_type": assessment["threat_type"],
            "title": assessment["title"],
            "description": assessment["description"],
            "explanation": assessment["explanation"],
            "composite_score": assessment["composite_score"],
            "model_metadata": {
                "model_name": model_res.get("model_name"),
                "model_version": SCHEMA_VERSION,
                "threshold": model_res.get("threshold"),
            },
            "top_contributors": model_res.get("top_contributors", []),
            "signature_matches": sig_matches
        }
