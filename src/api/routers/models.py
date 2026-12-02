"""
Model governance router: status, metadata, and dynamic model activation.
"""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.db.repository import IDSRepository
from src.collector.pipeline import pipeline_instance
from src.api.schemas import ModelStatusResponse, ModelActivationPayload
from src.api.auth import require_admin
from src.data.features import SCHEMA_VERSION

router = APIRouter(prefix="/models", tags=["Models"])


@router.get("/status", response_model=ModelStatusResponse)
async def get_models_status():
    """Inspects the currently active detection model and available checkpoints."""
    engine = pipeline_instance.engine
    active_type = engine.active_model_type
    is_fitted = bool(engine.active_model and getattr(engine.active_model, "is_fitted", False))
    threshold = getattr(engine.active_model, "raw_threshold", getattr(engine.active_model, "threshold", None))

    available = [
        {
            "id": "isolation_forest",
            "name": "Isolation Forest",
            "type": "isolation_forest",
            "algorithm": "Tree Partitioning",
            "is_active": active_type == "isolation_forest",
            "description": "Unsupervised ensemble isolating anomalous points via random splits.",
            "threshold": threshold if active_type == "isolation_forest" else 0.557,
        },
        {
            "id": "autoencoder",
            "name": "Deep Autoencoder",
            "type": "autoencoder",
            "algorithm": "PyTorch Neural Bottleneck",
            "is_active": active_type == "autoencoder",
            "description": "Reconstruction loss network flagging high Mean Squared Error deviations.",
            "threshold": threshold if active_type == "autoencoder" else 0.257,
        }
    ]

    return ModelStatusResponse(
        active_model=active_type,
        is_fitted=is_fitted,
        schema_version=SCHEMA_VERSION,
        threshold=threshold,
        available_models=available
    )


@router.get("")
async def list_models():
    """Returns available model architectures and their operational characteristics."""
    return await get_models_status()


@router.post("/{model_id}/activate")
async def activate_model(
    model_id: str,
    db: AsyncSession = Depends(get_db),
    admin_user: dict = Depends(require_admin)
):
    """Activates a model version after verifying schema and checkpoint compatibility."""
    if model_id not in ["isolation_forest", "autoencoder"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unknown model identifier '{model_id}'. Supported: 'isolation_forest', 'autoencoder'."
        )

    try:
        success = pipeline_instance.engine.switch_model(model_id)
        if not success:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Model '{model_id}' failed compatibility validation upon loading."
            )

        repo = IDSRepository(db)
        await repo.log_audit(
            username=admin_user.get("username", "admin"),
            action="ACTIVATE_MODEL",
            resource_type="AIModel",
            resource_id=model_id,
            details={"switched_to": model_id}
        )

        return {
            "status": "success",
            "message": f"Successfully activated model '{model_id}'.",
            "active_model": model_id
        }
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to activate model: {str(e)}"
        )
