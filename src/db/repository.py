"""
Repository functions for database operations on events, alerts, models, and stats.
"""
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional, Tuple
from sqlalchemy import select, update, desc, func, and_, or_
from sqlalchemy.ext.asyncio import AsyncSession

from src.db.models import NetworkEvent, SecurityAlert, ModelMetadataRecord, ModelEvaluationRecord, AuditLog, User


class IDSRepository:
    """Async repository for querying and mutating IDS database entities."""

    def __init__(self, session: AsyncSession):
        self.session = session

    # --- Events ---
    async def create_event(self, event_data: Dict[str, Any]) -> NetworkEvent:
        event = NetworkEvent(**event_data)
        self.session.add(event)
        await self.session.flush()
        return event

    async def get_events(
        self,
        skip: int = 0,
        limit: int = 50,
        only_anomalies: bool = False,
        protocol: Optional[str] = None,
        ip_query: Optional[str] = None,
    ) -> Tuple[List[NetworkEvent], int]:
        query = select(NetworkEvent)
        filters = []

        if only_anomalies:
            filters.append(NetworkEvent.is_anomaly == True)
        if protocol:
            filters.append(NetworkEvent.protocol.ilike(f"%{protocol}%"))
        if ip_query:
            filters.append(or_(
                NetworkEvent.source_ip.ilike(f"%{ip_query}%"),
                NetworkEvent.destination_ip.ilike(f"%{ip_query}%")
            ))

        if filters:
            query = query.where(and_(*filters))

        # Total count
        count_q = select(func.count(NetworkEvent.id))
        if filters:
            count_q = count_q.where(and_(*filters))
        total_res = await self.session.execute(count_q)
        total = total_res.scalar_one()

        query = query.order_by(desc(NetworkEvent.timestamp)).offset(skip).limit(limit)
        res = await self.session.execute(query)
        events = list(res.scalars().all())
        return events, total

    # --- Alerts ---
    async def create_alert(self, alert_data: Dict[str, Any]) -> SecurityAlert:
        alert = SecurityAlert(**alert_data)
        self.session.add(alert)
        await self.session.flush()
        return alert

    async def get_alerts(
        self,
        skip: int = 0,
        limit: int = 50,
        severity: Optional[str] = None,
        status: Optional[str] = None,
        search: Optional[str] = None,
    ) -> Tuple[List[SecurityAlert], int]:
        query = select(SecurityAlert)
        filters = []

        if severity:
            filters.append(SecurityAlert.severity == severity.upper())
        if status:
            filters.append(SecurityAlert.status == status.upper())
        if search:
            filters.append(or_(
                SecurityAlert.source_ip.ilike(f"%{search}%"),
                SecurityAlert.destination_ip.ilike(f"%{search}%"),
                SecurityAlert.title.ilike(f"%{search}%"),
                SecurityAlert.description.ilike(f"%{search}%")
            ))

        if filters:
            query = query.where(and_(*filters))

        count_q = select(func.count(SecurityAlert.id))
        if filters:
            count_q = count_q.where(and_(*filters))
        total_res = await self.session.execute(count_q)
        total = total_res.scalar_one()

        query = query.order_by(desc(SecurityAlert.timestamp)).offset(skip).limit(limit)
        res = await self.session.execute(query)
        alerts = list(res.scalars().all())
        return alerts, total

    async def get_alert_by_id(self, alert_id: int) -> Optional[SecurityAlert]:
        res = await self.session.execute(select(SecurityAlert).where(SecurityAlert.id == alert_id))
        return res.scalar_one_or_none()

    async def update_alert(
        self,
        alert_id: int,
        status: Optional[str] = None,
        analyst_notes: Optional[str] = None,
        reviewed_by: Optional[str] = None
    ) -> Optional[SecurityAlert]:
        alert = await self.get_alert_by_id(alert_id)
        if not alert:
            return None

        if status:
            alert.status = status.upper()
        if analyst_notes is not None:
            alert.analyst_notes = analyst_notes
        if reviewed_by:
            alert.reviewed_by = reviewed_by
            alert.reviewed_at = datetime.utcnow()

        await self.session.flush()
        return alert

    # --- Stats ---
    async def get_dashboard_stats(self) -> Dict[str, Any]:
        # Events total
        total_events_res = await self.session.execute(select(func.count(NetworkEvent.id)))
        total_events = total_events_res.scalar_one() or 0

        # Anomalies total
        total_anom_res = await self.session.execute(
            select(func.count(NetworkEvent.id)).where(NetworkEvent.is_anomaly == True)
        )
        total_anomalies = total_anom_res.scalar_one() or 0

        # Unreviewed alerts
        unreviewed_res = await self.session.execute(
            select(func.count(SecurityAlert.id)).where(SecurityAlert.status.in_(["NEW", "INVESTIGATING"]))
        )
        unreviewed_alerts = unreviewed_res.scalar_one() or 0

        # Total alerts
        total_alerts_res = await self.session.execute(select(func.count(SecurityAlert.id)))
        total_alerts = total_alerts_res.scalar_one() or 0

        # Severity breakdown
        sev_counts_res = await self.session.execute(
            select(SecurityAlert.severity, func.count(SecurityAlert.id)).group_by(SecurityAlert.severity)
        )
        severity_counts = {sev: count for sev, count in sev_counts_res.all()}

        # Recent 10 alerts
        recent_alerts_res = await self.session.execute(
            select(SecurityAlert).order_by(desc(SecurityAlert.timestamp)).limit(10)
        )
        recent_alerts = list(recent_alerts_res.scalars().all())

        return {
            "total_events": total_events,
            "total_anomalies": total_anomalies,
            "total_alerts": total_alerts,
            "unreviewed_alerts": unreviewed_alerts,
            "severity_counts": {
                "CRITICAL": severity_counts.get("CRITICAL", 0),
                "HIGH": severity_counts.get("HIGH", 0),
                "MEDIUM": severity_counts.get("MEDIUM", 0),
                "LOW": severity_counts.get("LOW", 0),
                "INFORMATIONAL": severity_counts.get("INFORMATIONAL", 0),
            },
            "recent_alerts": recent_alerts
        }

    # --- Models & Evaluations ---
    async def save_evaluation(self, eval_data: Dict[str, Any]) -> ModelEvaluationRecord:
        record = ModelEvaluationRecord(**eval_data)
        self.session.add(record)
        await self.session.flush()
        return record

    async def get_evaluations(self, limit: int = 20) -> List[ModelEvaluationRecord]:
        res = await self.session.execute(
            select(ModelEvaluationRecord).order_by(desc(ModelEvaluationRecord.created_at)).limit(limit)
        )
        return list(res.scalars().all())

    # --- Audit Logs ---
    async def log_audit(self, username: str, action: str, resource_type: str, resource_id: Optional[str] = None, details: Optional[Dict[str, Any]] = None):
        audit = AuditLog(
            username=username,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            details=details
        )
        self.session.add(audit)
        await self.session.flush()
