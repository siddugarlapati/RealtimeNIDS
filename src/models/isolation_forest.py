"""
Calibrated Isolation Forest Anomaly Detector.
Trains purely on benign flow baselines and computes continuous calibrated anomaly scores
with feature attribution and explainability.
"""
import os
import time
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple, Union
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

from src.data.features import FEATURE_COLUMNS, SCHEMA_VERSION


class IsolationForestAnomalyDetector:
    """Production-grade Isolation Forest with score calibration and explainability."""

    def __init__(
        self,
        n_estimators: int = 100,
        contamination: float = 0.05,
        random_state: int = 42,
        threshold: Optional[float] = None
    ):
        self.n_estimators = n_estimators
        self.contamination = contamination
        self.random_state = random_state
        self.threshold = threshold  # Calibrated decision threshold on normalized score (0.0 - 1.0)
        self.raw_threshold: Optional[float] = None  # Threshold on raw score_samples

        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=-1
        )
        self.scaler = RobustScaler()

        # Training metadata
        self.is_fitted = False
        self.schema_version = SCHEMA_VERSION
        self.feature_columns = list(FEATURE_COLUMNS)
        self.training_metadata: Dict[str, Any] = {}
        self.benign_medians: Optional[np.ndarray] = None
        self.benign_iqrs: Optional[np.ndarray] = None

    def fit(self, X: pd.DataFrame, calibration_quantile: float = 0.95) -> "IsolationForestAnomalyDetector":
        """
        Fits on benign network flows and calibrates the anomaly score threshold.
        """
        # Validate schema
        X_mat = self._validate_and_order(X)

        start_time = time.time()
        # Scale features using RobustScaler (resistant to initial dataset noise)
        X_scaled = self.scaler.fit_transform(X_mat)

        # Store baseline statistics for feature attribution
        self.benign_medians = np.median(X_mat, axis=0)
        q75 = np.percentile(X_mat, 75, axis=0)
        q25 = np.percentile(X_mat, 25, axis=0)
        self.benign_iqrs = np.maximum(q75 - q25, 1e-3)

        # Fit Isolation Forest
        self.model.fit(X_scaled)
        self.is_fitted = True

        # Score benign samples
        raw_scores = self.model.score_samples(X_scaled)  # Typically negative (-0.8 to -0.2)
        # In scikit-learn IsolationForest, lower scores = more abnormal
        # We define raw anomaly measure: -raw_score (higher = more abnormal)
        raw_anomaly = -raw_scores

        # Calibrate threshold at the specified quantile of benign samples
        self.raw_threshold = float(np.quantile(raw_anomaly, calibration_quantile))
        self.threshold = float(self.raw_threshold)

        train_duration = time.time() - start_time
        self.training_metadata = {
            "model_type": "isolation_forest",
            "schema_version": self.schema_version,
            "n_samples": len(X),
            "n_features": len(self.feature_columns),
            "features": self.feature_columns,
            "raw_threshold": self.raw_threshold,
            "calibration_quantile": calibration_quantile,
            "train_duration_sec": train_duration,
            "fitted_at": time.time(),
        }
        return self

    def predict_sample(self, vector: Union[List[float], np.ndarray, Dict[str, float]]) -> Dict[str, Any]:
        """
        Infers anomaly score, binary decision, and feature explanations for a single flow vector.
        """
        if not self.is_fitted:
            raise RuntimeError("Model has not been fitted or loaded.")

        if isinstance(vector, dict):
            raw_vec = [float(vector[col]) for col in self.feature_columns]
        elif isinstance(vector, (list, tuple)):
            raw_vec = [float(v) for v in vector]
        elif isinstance(vector, np.ndarray):
            raw_vec = vector.flatten().tolist()
        else:
            raise TypeError("Unsupported vector type")

        if len(raw_vec) != len(self.feature_columns):
            raise ValueError(f"Expected {len(self.feature_columns)} features, got {len(raw_vec)}")

        arr = np.array([raw_vec], dtype=np.float64)
        scaled = self.scaler.transform(arr)

        raw_score = self.model.score_samples(scaled)[0]
        anomaly_metric = float(-raw_score)  # Higher is more anomalous

        # Calibrated normalized score [0.0, 1.0] relative to threshold
        # If score == threshold, normalized score ~ 0.5. If significantly higher, approaches 1.0
        normalized_score = float(1.0 / (1.0 + np.exp(-4.0 * (anomaly_metric - self.raw_threshold) / max(abs(self.raw_threshold), 0.1))))
        is_anomaly = bool(anomaly_metric >= self.raw_threshold)

        # Feature Attribution / Explainability
        # Compare current sample with benign baseline medians normalized by IQR
        deviations = {}
        top_contributors = []
        if self.benign_medians is not None and self.benign_iqrs is not None:
            dev_scores = np.abs(arr[0] - self.benign_medians) / self.benign_iqrs
            for idx, col in enumerate(self.feature_columns):
                deviations[col] = float(dev_scores[idx])

            # Sort descending to find top abnormal features
            sorted_feats = sorted(deviations.items(), key=lambda x: x[1], reverse=True)
            top_contributors = [
                {
                    "feature": feat,
                    "deviation_ratio": round(dev, 2),
                    "observed_value": round(float(arr[0][self.feature_columns.index(feat)]), 4),
                    "baseline_median": round(float(self.benign_medians[self.feature_columns.index(feat)]), 4)
                }
                for feat, dev in sorted_feats[:3] if dev > 1.5
            ]

        return {
            "is_anomaly": is_anomaly,
            "anomaly_score": round(normalized_score, 4),
            "raw_score": round(raw_score, 4),
            "anomaly_metric": round(anomaly_metric, 4),
            "threshold": round(float(self.raw_threshold), 4),
            "model_name": "Isolation Forest",
            "model_version": self.schema_version,
            "top_contributors": top_contributors,
        }

    def predict_batch(self, X: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray]:
        """
        Batch prediction returning (is_anomaly_array, normalized_scores_array).
        """
        X_mat = self._validate_and_order(X)
        scaled = self.scaler.transform(X_mat)
        raw_scores = self.model.score_samples(scaled)
        anomaly_metrics = -raw_scores
        is_anom = (anomaly_metrics >= self.raw_threshold).astype(int)
        norm_scores = 1.0 / (1.0 + np.exp(-4.0 * (anomaly_metrics - self.raw_threshold) / max(abs(self.raw_threshold), 0.1)))
        return is_anom, norm_scores

    def _validate_and_order(self, X: pd.DataFrame) -> np.ndarray:
        if not isinstance(X, pd.DataFrame):
            raise TypeError("Expected input as pandas DataFrame")
        missing = set(self.feature_columns) - set(X.columns)
        if missing:
            raise ValueError(f"Missing required feature columns: {missing}")
        return X[self.feature_columns].to_numpy(dtype=np.float64)

    def save(self, filepath: Union[str, Path]) -> str:
        """Saves model, scaler, and training metadata to disk."""
        path = Path(filepath)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "model": self.model,
            "scaler": self.scaler,
            "raw_threshold": self.raw_threshold,
            "threshold": self.threshold,
            "schema_version": self.schema_version,
            "feature_columns": self.feature_columns,
            "training_metadata": self.training_metadata,
            "benign_medians": self.benign_medians,
            "benign_iqrs": self.benign_iqrs,
            "is_fitted": self.is_fitted
        }
        joblib.dump(payload, str(path))
        return str(path)

    @classmethod
    def load(cls, filepath: Union[str, Path]) -> "IsolationForestAnomalyDetector":
        """Loads a persisted model checkpoint."""
        path = Path(filepath)
        if not path.exists():
            raise FileNotFoundError(f"Model file not found at: {path}")

        payload = joblib.load(str(path))
        instance = cls()
        instance.model = payload["model"]
        instance.scaler = payload["scaler"]
        instance.raw_threshold = payload.get("raw_threshold", payload.get("threshold"))
        instance.threshold = payload.get("threshold")
        instance.schema_version = payload.get("schema_version", SCHEMA_VERSION)
        instance.feature_columns = payload.get("feature_columns", list(FEATURE_COLUMNS))
        instance.training_metadata = payload.get("training_metadata", {})
        instance.benign_medians = payload.get("benign_medians")
        instance.benign_iqrs = payload.get("benign_iqrs")
        instance.is_fitted = payload.get("is_fitted", True)
        return instance
