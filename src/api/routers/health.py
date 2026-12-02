"""
Health, readiness, and overall system statistics router.
"""
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.db.repository import IDSRepository
from src.collector.pipeline import pipeline_instance
from src.api.schemas import DashboardStatsResponse

router = APIRouter(tags=["Health & Stats"])


@router.get("/health")
async def get_health():
    """Liveness probe returning service and collector health."""
    health_data = pipeline_instance.get_health()
    return {
        "status": "healthy",
        "service": "AI-IDS",
        "pipeline": health_data
    }


@router.get("/ready")
async def get_readiness():
    """Readiness probe checking pipeline readiness and model loading."""
    engine_fitted = bool(
        pipeline_instance.engine.active_model and
        getattr(pipeline_instance.engine.active_model, "is_fitted", False)
    )
    return {
        "ready": engine_fitted and pipeline_instance.is_running,
        "model_loaded": engine_fitted,
        "pipeline_running": pipeline_instance.is_running
    }


@router.get("/stats", response_model=DashboardStatsResponse)
async def get_stats(db: AsyncSession = Depends(get_db)):
    """Fetches high-level operational metrics and recent alert summaries for dashboard."""
    repo = IDSRepository(db)
    db_stats = await repo.get_dashboard_stats()
    pipeline_health = pipeline_instance.get_health()

    return DashboardStatsResponse(
        total_events=db_stats["total_events"],
        total_anomalies=db_stats["total_anomalies"],
        total_alerts=db_stats["total_alerts"],
        unreviewed_alerts=db_stats["unreviewed_alerts"],
        severity_counts=db_stats["severity_counts"],
        pipeline_health=pipeline_health,
        recent_alerts=db_stats["recent_alerts"]
    )
