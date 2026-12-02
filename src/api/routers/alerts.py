"""
Alert management router for security triage, filtering, and notes.
"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.db.repository import IDSRepository
from src.api.schemas import AlertResponse, AlertListResponse, AlertUpdatePayload
from src.api.auth import get_current_user

router = APIRouter(prefix="/alerts", tags=["Alerts"])


@router.get("", response_model=AlertListResponse)
async def list_alerts(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    severity: Optional[str] = Query(None, description="CRITICAL, HIGH, MEDIUM, LOW, INFORMATIONAL"),
    status: Optional[str] = Query(None, description="NEW, INVESTIGATING, RESOLVED, FALSE_POSITIVE"),
    search: Optional[str] = Query(None, description="Search by IP, title, or description"),
    db: AsyncSession = Depends(get_db)
):
    """Lists security alerts with pagination, filtering, and full-text search."""
    repo = IDSRepository(db)
    alerts, total = await repo.get_alerts(
        skip=skip, limit=limit, severity=severity, status=status, search=search
    )
    return AlertListResponse(total=total, skip=skip, limit=limit, alerts=alerts)


@router.get("/{alert_id}", response_model=AlertResponse)
async def get_alert(alert_id: int, db: AsyncSession = Depends(get_db)):
    """Retrieves full detail and explainability evidence for a specific alert."""
    repo = IDSRepository(db)
    alert = await repo.get_alert_by_id(alert_id)
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")
    return alert


@router.patch("/{alert_id}", response_model=AlertResponse)
async def update_alert(
    alert_id: int,
    payload: AlertUpdatePayload,
    db: AsyncSession = Depends(get_db),
    user: dict = Depends(get_current_user)
):
    """Updates alert triage status and attaches security analyst notes."""
    repo = IDSRepository(db)
    alert = await repo.update_alert(
        alert_id=alert_id,
        status=payload.status,
        analyst_notes=payload.analyst_notes,
        reviewed_by=user.get("username", "analyst")
    )
    if not alert:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found")

    await repo.log_audit(
        username=user.get("username", "analyst"),
        action="UPDATE_ALERT_STATUS",
        resource_type="SecurityAlert",
        resource_id=str(alert_id),
        details={"new_status": payload.status, "notes": payload.analyst_notes}
    )
    return alert
