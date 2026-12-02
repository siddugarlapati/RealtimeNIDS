"""
Model training and threshold calibration pipeline.
Trains Isolation Forest and PyTorch Autoencoder models strictly on benign traffic,
calibrates decision thresholds, saves models to disk, and runs comparative evaluation.
"""
import os
import argparse
from pathlib import Path
from typing import Optional, Tuple
import pandas as pd
from sklearn.model_selection import train_test_split

from src.config import settings
from src.data.dataset_loader import load_cic_dataset, generate_synthetic_benchmark
from src.models.isolation_forest import IsolationForestAnomalyDetector
from src.models.autoencoder import AutoencoderAnomalyDetector
from src.models.evaluator import ModelEvaluator


def train_and_calibrate_models(
    dataset_csv: Optional[str] = None,
    output_dir: str = "models",
    calibration_quantile: float = 0.95,
    random_seed: int = 42
) -> Tuple[IsolationForestAnomalyDetector, AutoencoderAnomalyDetector, dict]:
    """
    Executes end-to-end model training, threshold calibration, and evaluation.
    """
    out_path = settings.resolve_path(output_dir)
    out_path.mkdir(parents=True, exist_ok=True)

    print(f"[*] Starting AI-IDS model training pipeline...")
    if dataset_csv and Path(dataset_csv).exists():
        print(f"[*] Loading dataset from CSV: {dataset_csv}")
        X, y = load_cic_dataset(dataset_csv, random_seed=random_seed)
    else:
        print("[*] Generating synthetic benchmark dataset (CIC-IDS2017 distribution)...")
        X, y = generate_synthetic_benchmark(n_benign=5000, n_attack=1200, random_seed=random_seed)

    # Separate benign and attack traffic
    # Rule: Unsupervised models MUST train ONLY on benign flows
    benign_mask = (y == 0)
    X_benign = X[benign_mask]

    # Split benign into Train (80%) and Calibration/Holdout (20%)
    X_train_benign, X_calib_benign = train_test_split(
        X_benign, test_size=0.20, random_state=random_seed, shuffle=True
    )
    print(f"[*] Benign Training samples: {len(X_train_benign)}, Benign Calibration samples: {len(X_calib_benign)}")

    # 1. Train Isolation Forest
    print("[*] Training Isolation Forest model...")
    iforest = IsolationForestAnomalyDetector(random_state=random_seed)
    iforest.fit(X_train_benign, calibration_quantile=calibration_quantile)
    iforest_file = out_path / "isolation_forest.joblib"
    iforest.save(iforest_file)
    print(f"[+] Isolation Forest trained & saved to: {iforest_file} (Threshold: {iforest.raw_threshold:.4f})")

    # 2. Train PyTorch Deep Autoencoder
    print("[*] Training PyTorch Deep Autoencoder...")
    autoencoder = AutoencoderAnomalyDetector()
    autoencoder.fit(X_train_benign, epochs=30, batch_size=64, calibration_quantile=calibration_quantile)
    ae_file = out_path / "autoencoder.pt"
    autoencoder.save(ae_file)
    print(f"[+] Deep Autoencoder trained & saved to: {ae_file} (Threshold MSE: {autoencoder.threshold:.4f})")

    # 3. Create evaluation set using held-out benign + attack flows
    X_attack = X[~benign_mask]
    X_eval = pd.concat([X_calib_benign, X_attack], ignore_index=True)
    y_eval = pd.Series([0] * len(X_calib_benign) + [1] * len(X_attack), name="label")

    print(f"[*] Evaluating models on held-out benchmark ({len(X_eval)} flows: {len(X_calib_benign)} benign, {len(X_attack)} attack)...")
    eval_results = ModelEvaluator.compare_models(iforest, autoencoder, X_eval, y_eval)

    print("\n" + "=" * 50)
    print("           MODEL BENCHMARK RESULTS")
    print("=" * 50)
    for model_key, res in eval_results["models"].items():
        print(f"\nModel: {res['model_name']}")
        print(f"  Precision:           {res['precision']:.4f}")
        print(f"  Recall:              {res['recall']:.4f}")
        print(f"  F1 Score:            {res['f1_score']:.4f}")
        print(f"  False Positive Rate: {res['false_positive_rate']:.4f}")
        print(f"  Inference Latency:   {res['inference_latency_us']} µs/flow")
        print(f"  Confusion Matrix:    TN={res['true_negatives']}, FP={res['false_positives']}, FN={res['false_negatives']}, TP={res['true_positives']}")
    print("=" * 50 + "\n")

    return iforest, autoencoder, eval_results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train and evaluate AI-IDS anomaly models.")
    parser.add_argument("--dataset", type=str, default=None, help="Path to CIC-IDS CSV file")
    parser.add_argument("--output-dir", type=str, default="models", help="Directory to save model checkpoints")
    parser.add_argument("--quantile", type=float, default=0.95, help="Calibration quantile (default 0.95)")
    args = parser.parse_args()

    train_and_calibrate_models(args.dataset, args.output_dir, args.quantile)
