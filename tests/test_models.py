"""
Unit tests for Isolation Forest and PyTorch Autoencoder anomaly detectors.
"""
import pytest
import numpy as np
import pandas as pd
from pathlib import Path

from src.data.dataset_loader import generate_synthetic_benchmark
from src.models.isolation_forest import IsolationForestAnomalyDetector
from src.models.autoencoder import AutoencoderAnomalyDetector
from src.models.evaluator import ModelEvaluator


@pytest.fixture
def benchmark_data():
    X, y = generate_synthetic_benchmark(n_benign=300, n_attack=80, random_seed=42)
    return X, y


def test_isolation_forest_fit_and_predict(benchmark_data, tmp_path):
    X, y = benchmark_data
    X_benign = X[y == 0]

    detector = IsolationForestAnomalyDetector(n_estimators=30, random_state=42)
    detector.fit(X_benign, calibration_quantile=0.95)

    assert detector.is_fitted is True
    assert detector.raw_threshold is not None

    # Predict single sample
    sample = X.iloc[0].to_dict()
    res = detector.predict_sample(sample)
    assert "is_anomaly" in res
    assert "anomaly_score" in res
    assert 0.0 <= res["anomaly_score"] <= 1.0
    assert "top_contributors" in res

    # Save and reload
    save_file = tmp_path / "iforest_test.joblib"
    detector.save(save_file)
    loaded = IsolationForestAnomalyDetector.load(save_file)
    assert loaded.is_fitted is True
    assert loaded.raw_threshold == detector.raw_threshold


def test_autoencoder_fit_and_predict(benchmark_data, tmp_path):
    X, y = benchmark_data
    X_benign = X[y == 0]

    detector = AutoencoderAnomalyDetector()
    detector.fit(X_benign, epochs=5, batch_size=32, calibration_quantile=0.95)

    assert detector.is_fitted is True
    assert detector.threshold is not None

    sample = X.iloc[0].to_dict()
    res = detector.predict_sample(sample)
    assert "is_anomaly" in res
    assert "reconstruction_mse" in res
    assert "anomaly_score" in res
    assert 0.0 <= res["anomaly_score"] <= 1.0

    # Save and reload
    save_file = tmp_path / "autoencoder_test.pt"
    detector.save(save_file)
    loaded = AutoencoderAnomalyDetector.load(save_file)
    assert loaded.is_fitted is True
    assert loaded.threshold == detector.threshold


def test_model_evaluator(benchmark_data):
    X, y = benchmark_data
    X_benign = X[y == 0]

    iforest = IsolationForestAnomalyDetector(n_estimators=20, random_state=42)
    iforest.fit(X_benign)

    ae = AutoencoderAnomalyDetector()
    ae.fit(X_benign, epochs=5, batch_size=32)

    comparison = ModelEvaluator.compare_models(iforest, ae, X, y)
    assert "models" in comparison
    assert "isolation_forest" in comparison["models"]
    assert "autoencoder" in comparison["models"]

    if_res = comparison["models"]["isolation_forest"]
    assert "precision" in if_res
    assert "recall" in if_res
    assert "f1_score" in if_res
    assert "confusion_matrix" in if_res
    assert "inference_latency_us" in if_res
