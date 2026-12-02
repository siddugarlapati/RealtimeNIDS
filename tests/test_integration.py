"""
End-to-End integration tests for ingestion -> inference -> PostgreSQL persistence.
"""
import pytest
import asyncio
from src.collector.pipeline import pipeline_instance
from src.collector.generator import SampleTelemetryGenerator
from src.db.session import async_session_factory
from src.db.repository import IDSRepository


@pytest.mark.asyncio
async def test_end_to_end_pipeline_processing():
    # Ensure pipeline is started
    if not pipeline_instance.is_running:
        await pipeline_instance.start()

    # Ingest a definite threat flow (port scan)
    threat_flow = SampleTelemetryGenerator._generate_threat_flow("port_scan")
    await pipeline_instance.ingest_event(threat_flow)

    # Allow async consumer to process
    await asyncio.sleep(1.0)

    assert pipeline_instance.events_processed >= 1

    # Verify persistence directly from PostgreSQL database
    async with async_session_factory() as session:
        repo = IDSRepository(session)
        events, total_events = await repo.get_events(limit=5)
        assert total_events >= 1

        alerts, total_alerts = await repo.get_alerts(limit=5)
        assert total_alerts >= 1

        first_alert = alerts[0]
        assert first_alert.severity in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
        assert first_alert.title is not None
        assert first_alert.explanation is not None
