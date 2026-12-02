"""
Event explorer router for inspecting raw network flow telemetry.
"""
from typing import Optional
from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.session import get_db
from src.db.repository import IDSRepository
from src.api.schemas import EventResponse, EventListResponse

router = APIRouter(prefix="/events", tags=["Events"])


@router.get("", response_model=EventListResponse)
async def list_events(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    only_anomalies: bool = Query(False, description="Filter solely for flows flagged anomalous"),
    protocol: Optional[str] = Query(None, description="TCP, UDP, ICMP"),
    ip_query: Optional[str] = Query(None, description="Filter by source or destination IP"),
    db: AsyncSession = Depends(get_db)
):
    """Fetches paginated network flow records with optional attribute filters."""
    repo = IDSRepository(db)
    events, total = await repo.get_events(
        skip=skip,
        limit=limit,
        only_anomalies=only_anomalies,
        protocol=protocol,
        ip_query=ip_query
    )
    return EventListResponse(total=total, skip=skip, limit=limit, events=events)
