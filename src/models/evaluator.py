"""
Model evaluation workflow for comparative benchmarking between
Isolation Forest and PyTorch Deep Autoencoder on held-out evaluation scenarios.
"""
import time
from typing import Dict, Any, Tuple, Optional
import numpy as np
import pandas as pd
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score


class ModelEvaluator:
    """Evaluates and compares anomaly detectors on labeled benchmark splits."""

    @staticmethod
    def evaluate_detector(model, X_eval: pd.DataFrame, y_true: pd.Series, model_name: str) -> Dict[str, Any]:
        """
        Runs comprehensive evaluation against ground truth labels (0=Benign, 1=Attack).
        """
        start_time = time.perf_counter()
        is_anom, scores = model.predict_batch(X_eval)
        latency_total = time.perf_counter() - start_time
        latency_us_per_sample = round((latency_total / max(len(X_eval), 1)) * 1e6, 2)

        y_arr = y_true.to_numpy()
        cm = confusion_matrix(y_arr, is_anom, labels=[0, 1])
        tn, fp, fn, tp = cm.ravel()

        precision = float(precision_score(y_arr, is_anom, zero_division=0))
        recall = float(recall_score(y_arr, is_anom, zero_division=0))
        f1 = float(f1_score(y_arr, is_anom, zero_division=0))

        fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
        fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
        accuracy = float((tp + tn) / len(y_arr)) if len(y_arr) > 0 else 0.0

        return {
            "model_name": model_name,
            "accuracy": round(accuracy, 4),
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "false_negative_rate": round(fnr, 4),
            "true_positives": int(tp),
            "false_positives": int(fp),
            "true_negatives": int(tn),
            "false_negatives": int(fn),
            "confusion_matrix": {
                "tn": int(tn), "fp": int(fp),
                "fn": int(fn), "tp": int(tp)
            },
            "total_samples": int(len(y_arr)),
            "benign_samples": int(tn + fp),
            "attack_samples": int(tp + fn),
            "inference_latency_us": latency_us_per_sample,
            "evaluated_at": time.time()
        }

    @classmethod
    def compare_models(
        cls,
        iforest_model,
        autoencoder_model,
        X_eval: pd.DataFrame,
        y_true: pd.Series,
        dataset_name: str = "CIC-IDS Held-out Benchmark"
    ) -> Dict[str, Any]:
        """Runs side-by-side evaluation of both models on identical evaluation data."""
        iforest_metrics = cls.evaluate_detector(iforest_model, X_eval, y_true, "Isolation Forest")
        autoencoder_metrics = cls.evaluate_detector(autoencoder_model, X_eval, y_true, "Deep Autoencoder")

        return {
            "dataset_name": dataset_name,
            "evaluation_timestamp": time.time(),
            "sample_count": len(X_eval),
            "models": {
                "isolation_forest": iforest_metrics,
                "autoencoder": autoencoder_metrics
            },
            "comparison": {
                "higher_f1": "Isolation Forest" if iforest_metrics["f1_score"] >= autoencoder_metrics["f1_score"] else "Deep Autoencoder",
                "lower_fpr": "Isolation Forest" if iforest_metrics["false_positive_rate"] <= autoencoder_metrics["false_positive_rate"] else "Deep Autoencoder",
                "faster_latency": "Isolation Forest" if iforest_metrics["inference_latency_us"] <= autoencoder_metrics["inference_latency_us"] else "Deep Autoencoder"
            }
        }
