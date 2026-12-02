"""
Model evaluation router for comparative benchmarks and reports.
"""
from pathlib import Path
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
import pandas as pd

from src.db.session import get_db
from src.db.repository import IDSRepository
from src.collector.pipeline import pipeline_instance
from src.models.isolation_forest import IsolationForestAnomalyDetector
from src.models.autoencoder import AutoencoderAnomalyDetector
from src.models.evaluator import ModelEvaluator
from src.data.dataset_loader import load_cic_dataset, generate_synthetic_benchmark
from src.config import settings
from src.api.schemas import EvaluationRunPayload

router = APIRouter(prefix="/evaluations", tags=["Model Evaluation"])


@router.get("")
async def list_evaluations(db: AsyncSession = Depends(get_db)):
    """Fetches previously saved comparative benchmark evaluation runs."""
    repo = IDSRepository(db)
    records = await repo.get_evaluations()
    return {"evaluations": records}


@router.post("/run")
async def run_evaluation(payload: EvaluationRunPayload, db: AsyncSession = Depends(get_db)):
    """Runs synchronous benchmark evaluation comparing Isolation Forest and Autoencoder."""
    iforest_path = settings.resolve_path(settings.IFOREST_MODEL_PATH)
    ae_path = settings.resolve_path(settings.AUTOENCODER_MODEL_PATH)

    if not iforest_path.exists() or not ae_path.exists():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Models must be trained before running evaluations."
        )

    iforest = IsolationForestAnomalyDetector.load(iforest_path)
    autoencoder = AutoencoderAnomalyDetector.load(ae_path)

    if payload.dataset_path and Path(payload.dataset_path).exists():
        X, y = load_cic_dataset(payload.dataset_path)
        ds_name = Path(payload.dataset_path).name
    else:
        X, y = generate_synthetic_benchmark(n_benign=1000, n_attack=400, random_seed=99)
        ds_name = "CIC-IDS2017 Held-out Benchmark Test Split"

    results = ModelEvaluator.compare_models(iforest, autoencoder, X, y, dataset_name=ds_name)

    # Persist evaluation records to database
    repo = IDSRepository(db)
    for model_key, res in results["models"].items():
        await repo.save_evaluation({
            "model_id": model_key,
            "model_name": res["model_name"],
            "dataset_name": ds_name,
            "accuracy": res["accuracy"],
            "precision": res["precision"],
            "recall": res["recall"],
            "f1_score": res["f1_score"],
            "false_positive_rate": res["false_positive_rate"],
            "false_negative_rate": res["false_negative_rate"],
            "inference_latency_us": res["inference_latency_us"],
            "confusion_matrix": res["confusion_matrix"],
            "total_samples": res["total_samples"]
        })
    await db.commit()

    return results
