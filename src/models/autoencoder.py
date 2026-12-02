"""
PyTorch-based Deep Autoencoder Anomaly Detector for Network Telemetry.
Trains an encoder-decoder bottleneck network on benign flows and detects anomalies
based on feature reconstruction Mean Squared Error (MSE).
"""
import os
import time
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple, Union
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.preprocessing import StandardScaler

from src.data.features import FEATURE_COLUMNS, SCHEMA_VERSION


class AutoencoderNet(nn.Module):
    """Symmetric Autoencoder architecture with compression bottleneck."""

    def __init__(self, input_dim: int = 10, hidden_dim: int = 8, bottleneck_dim: int = 4):
        super().__init__()
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, hidden_dim),
            nn.BatchNorm1d(hidden_dim),
            nn.LeakyReLU(0.1),
            nn.Linear(hidden_dim, bottleneck_dim),
            nn.LeakyReLU(0.1),
        )
        self.decoder = nn.Sequential(
            nn.Linear(bottleneck_dim, hidden_dim),
            nn.BatchNorm1d(hidden_dim),
            nn.LeakyReLU(0.1),
            nn.Linear(hidden_dim, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        z = self.encoder(x)
        return self.decoder(z)


class AutoencoderAnomalyDetector:
    """Neural anomaly detector using reconstruction loss on normalized flow metrics."""

    def __init__(
        self,
        input_dim: int = len(FEATURE_COLUMNS),
        hidden_dim: int = 8,
        bottleneck_dim: int = 4,
        threshold: Optional[float] = None
    ):
        self.input_dim = input_dim
        self.hidden_dim = hidden_dim
        self.bottleneck_dim = bottleneck_dim
        self.threshold = threshold  # Calibrated reconstruction error threshold

        self.device = torch.device("cpu")
        self.model = AutoencoderNet(input_dim, hidden_dim, bottleneck_dim).to(self.device)
        self.scaler = StandardScaler()

        self.is_fitted = False
        self.schema_version = SCHEMA_VERSION
        self.feature_columns = list(FEATURE_COLUMNS)
        self.training_metadata: Dict[str, Any] = {}

    def fit(
        self,
        X: pd.DataFrame,
        epochs: int = 25,
        batch_size: int = 64,
        learning_rate: float = 0.005,
        calibration_quantile: float = 0.95
    ) -> "AutoencoderAnomalyDetector":
        """Fits the autoencoder on benign flows and calibrates the MSE threshold."""
        X_mat = self._validate_and_order(X)

        start_time = time.time()
        X_scaled = self.scaler.fit_transform(X_mat)

        dataset = torch.tensor(X_scaled, dtype=torch.float32)
        dataloader = torch.utils.data.DataLoader(dataset, batch_size=batch_size, shuffle=True)

        optimizer = torch.optim.Adam(self.model.parameters(), lr=learning_rate, weight_decay=1e-5)
        criterion = nn.MSELoss()

        self.model.train()
        for epoch in range(epochs):
            for batch in dataloader:
                batch = batch.to(self.device)
                optimizer.zero_grad()
                recon = self.model(batch)
                loss = criterion(recon, batch)
                loss.backward()
                optimizer.step()

        self.is_fitted = True
        self.model.eval()

        # Compute reconstruction error on training baseline to calibrate threshold
        with torch.no_grad():
            full_t = torch.tensor(X_scaled, dtype=torch.float32).to(self.device)
            reconstructed = self.model(full_t)
            sample_mses = torch.mean((full_t - reconstructed) ** 2, dim=1).cpu().numpy()

        self.threshold = float(np.quantile(sample_mses, calibration_quantile))

        train_duration = time.time() - start_time
        self.training_metadata = {
            "model_type": "autoencoder",
            "schema_version": self.schema_version,
            "n_samples": len(X),
            "n_features": len(self.feature_columns),
            "features": self.feature_columns,
            "threshold": self.threshold,
            "calibration_quantile": calibration_quantile,
            "epochs": epochs,
            "train_duration_sec": train_duration,
            "fitted_at": time.time(),
        }
        return self

    def predict_sample(self, vector: Union[List[float], np.ndarray, Dict[str, float]]) -> Dict[str, Any]:
        """Infers reconstruction error, anomaly score, and attribution for a single flow."""
        if not self.is_fitted:
            raise RuntimeError("Autoencoder model is not fitted or loaded.")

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

        self.model.eval()
        with torch.no_grad():
            t_input = torch.tensor(scaled, dtype=torch.float32).to(self.device)
            # Eval mode without batchnorm tracking for single sample
            recon = self.model.decoder(self.model.encoder(t_input))
            sq_err = ((t_input - recon) ** 2).cpu().numpy()[0]
            mse = float(np.mean(sq_err))

        is_anomaly = bool(mse >= self.threshold)
        # Normalized anomaly score [0.0 - 1.0] relative to calibrated threshold
        normalized_score = float(1.0 / (1.0 + np.exp(-3.0 * (mse - self.threshold) / max(self.threshold, 0.01))))

        # Explainability: which feature had the highest squared reconstruction error
        sorted_indices = np.argsort(sq_err)[::-1]
        top_contributors = []
        for idx in sorted_indices[:3]:
            feat = self.feature_columns[idx]
            feat_err = float(sq_err[idx])
            if feat_err > 1.0:
                top_contributors.append({
                    "feature": feat,
                    "reconstruction_error": round(feat_err, 4),
                    "observed_value": round(float(raw_vec[idx]), 4),
                })

        return {
            "is_anomaly": is_anomaly,
            "anomaly_score": round(normalized_score, 4),
            "reconstruction_mse": round(mse, 4),
            "threshold": round(float(self.threshold), 4),
            "model_name": "Deep Autoencoder",
            "model_version": self.schema_version,
            "top_contributors": top_contributors,
        }

    def predict_batch(self, X: pd.DataFrame) -> Tuple[np.ndarray, np.ndarray]:
        """Batch prediction returning (is_anomaly_array, normalized_scores_array)."""
        X_mat = self._validate_and_order(X)
        scaled = self.scaler.transform(X_mat)

        self.model.eval()
        with torch.no_grad():
            t_input = torch.tensor(scaled, dtype=torch.float32).to(self.device)
            recon = self.model(t_input)
            sample_mses = torch.mean((t_input - recon) ** 2, dim=1).cpu().numpy()

        is_anom = (sample_mses >= self.threshold).astype(int)
        norm_scores = 1.0 / (1.0 + np.exp(-3.0 * (sample_mses - self.threshold) / max(self.threshold, 0.01)))
        return is_anom, norm_scores

    def _validate_and_order(self, X: pd.DataFrame) -> np.ndarray:
        if not isinstance(X, pd.DataFrame):
            raise TypeError("Expected input as pandas DataFrame")
        missing = set(self.feature_columns) - set(X.columns)
        if missing:
            raise ValueError(f"Missing required feature columns: {missing}")
        return X[self.feature_columns].to_numpy(dtype=np.float64)

    def save(self, filepath: Union[str, Path]) -> str:
        """Saves model weights, scaler, and training metadata to disk."""
        path = Path(filepath)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "model_state": self.model.state_dict(),
            "scaler": self.scaler,
            "threshold": self.threshold,
            "input_dim": self.input_dim,
            "hidden_dim": self.hidden_dim,
            "bottleneck_dim": self.bottleneck_dim,
            "schema_version": self.schema_version,
            "feature_columns": self.feature_columns,
            "training_metadata": self.training_metadata,
            "is_fitted": self.is_fitted
        }
        torch.save(payload, str(path))
        return str(path)

    @classmethod
    def load(cls, filepath: Union[str, Path]) -> "AutoencoderAnomalyDetector":
        """Loads a saved Autoencoder checkpoint."""
        path = Path(filepath)
        if not path.exists():
            raise FileNotFoundError(f"Model file not found at: {path}")

        payload = torch.load(str(path), map_location="cpu", weights_only=False)
        instance = cls(
            input_dim=payload["input_dim"],
            hidden_dim=payload["hidden_dim"],
            bottleneck_dim=payload["bottleneck_dim"],
            threshold=payload["threshold"]
        )
        instance.scaler = payload["scaler"]
        instance.schema_version = payload.get("schema_version", SCHEMA_VERSION)
        instance.feature_columns = payload.get("feature_columns", list(FEATURE_COLUMNS))
        instance.training_metadata = payload.get("training_metadata", {})
        instance.is_fitted = payload.get("is_fitted", True)
        instance.model.load_state_dict(payload["model_state"])
        instance.model.eval()
        return instance
