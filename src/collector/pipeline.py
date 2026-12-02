"""
Real-time Event Processing Pipeline for AI-IDS.
Coordinates non-blocking telemetry ingestion, ML inference, PostgreSQL persistence,
and real-time WebSocket broadcast with backpressure and graceful shutdown.
"""
import asyncio
import time
import logging
from typing import Dict, Any, Optional, Callable, Awaitable
from concurrent.futures import ThreadPoolExecutor

from src.config import settings
from src.data.features import FlowFeatures
from src.detection.engine import HybridDetectionEngine
from src.collector.generator import SampleTelemetryGenerator
from src.collector.zeek_tailer import ZeekLogTailer
from src.collector.replay import ReplayEngine
from src.db.session import async_session_factory
from src.db.repository import IDSRepository

logger = logging.getLogger("ai_ids.pipeline")


class DetectionPipeline:
    """Orchestrates ingestion, inference, persistence, and WebSocket dispatch."""

    def __init__(self, engine: Optional[HybridDetectionEngine] = None):
        self.engine = engine or HybridDetectionEngine()
        self.replay_engine = ReplayEngine()
        self.event_queue: asyncio.Queue = asyncio.Queue(maxsize=5000)
        self.executor = ThreadPoolExecutor(max_workers=4)
        self.is_running = False

        # Mode & workers
        self.telemetry_mode = settings.TELEMETRY_MODE  # sample, zeek, replay
        self.zeek_tailer: Optional[ZeekLogTailer] = None
        self._producer_task: Optional[asyncio.Task] = None
        self._consumer_task: Optional[asyncio.Task] = None

        # WebSocket broadcast hook
        self.broadcast_callback: Optional[Callable[[Dict[str, Any]], Awaitable[None]]] = None

        # Runtime health & metrics
        self.events_processed = 0
        self.anomalies_detected = 0
        self.alerts_generated = 0
        self.dropped_events = 0
        self.last_latency_ms = 0.0
        self.average_latency_ms = 0.0

    async def start(self):
        """Starts the producer and consumer async tasks."""
        if self.is_running:
            return

        self.is_running = True
        logger.info("Starting detection pipeline in mode '%s'", self.telemetry_mode)

        self._consumer_task = asyncio.create_task(self._consume_and_process())
        self._producer_task = asyncio.create_task(self._produce_telemetry())

    async def stop(self):
        """Gracefully halts pipeline."""
        self.is_running = False
        if self.zeek_tailer:
            self.zeek_tailer.stop()
        if self.replay_engine.is_running:
            self.replay_engine.stop_replay()
        if self._producer_task and not self._producer_task.done():
            self._producer_task.cancel()
        if self._consumer_task and not self._consumer_task.done():
            self._consumer_task.cancel()
        self.executor.shutdown(wait=False)
        logger.info("Detection pipeline stopped.")

    async def ingest_event(self, raw_flow: Dict[str, Any]):
        """Injects a flow event into the processing queue with backpressure handling."""
        try:
            self.event_queue.put_nowait(raw_flow)
        except asyncio.QueueFull:
            self.dropped_events += 1
            logger.warning("Event queue full (backpressure applied). Dropped event. Total dropped: %d", self.dropped_events)

    async def _produce_telemetry(self):
        """Producer coroutine feeding telemetry into the bounded queue."""
        try:
            if self.telemetry_mode == "zeek":
                self.zeek_tailer = ZeekLogTailer(settings.ZEEK_LOG_PATH)
                loop = asyncio.get_running_loop()
                # Run sync generator in thread
                def tail_worker():
                    for record in self.zeek_tailer.stream_records():
                        if not self.is_running:
                            break
                        asyncio.run_coroutine_threadsafe(self.ingest_event(record), loop)

                await loop.run_in_executor(self.executor, tail_worker)

            else:
                # Default "sample" mode: generates realistic telemetry stream
                while self.is_running:
                    sample = SampleTelemetryGenerator.generate_flow(anomaly_probability=0.18)
                    await self.ingest_event(sample)
                    await asyncio.sleep(1.0)  # 1 event per second in default demo mode
        except asyncio.CancelledError:
            pass
        except Exception as e:
            logger.error("Producer loop encountered an error: %s", e)

    async def _consume_and_process(self):
        """Consumer coroutine: performs inference, DB persistence, and WebSocket broadcast."""
        loop = asyncio.get_running_loop()

        while self.is_running:
            try:
                raw_flow = await self.event_queue.get()
                t0 = time.perf_counter()

                # Run CPU-bound ML inference and rule matching in thread pool
                result = await loop.run_in_executor(
                    self.executor, self.engine.process_flow, raw_flow
                )
                t_latency = (time.perf_counter() - t0) * 1000.0  # ms
                self.last_latency_ms = round(t_latency, 2)
                self.average_latency_ms = round(
                    (self.average_latency_ms * 0.95) + (t_latency * 0.05), 2
                )

                flow: FlowFeatures = result["flow"]
                is_anomaly = result["is_anomaly"]
                is_threat = result["is_threat"]

                self.events_processed += 1
                if is_anomaly:
                    self.anomalies_detected += 1

                # Persist to PostgreSQL asynchronously
                alert_record = None
                async with async_session_factory() as session:
                    repo = IDSRepository(session)

                    event_data = {
                        "source_ip": flow.source_ip,
                        "destination_ip": flow.destination_ip,
                        "source_port": flow.source_port,
                        "destination_port": flow.destination_port,
                        "protocol": flow.protocol,
                        "service": flow.service,
                        "conn_state": flow.conn_state,
                        "flow_duration": flow.flow_duration,
                        "flow_bytes": flow.flow_bytes,
                        "flow_byte_rate": flow.flow_byte_rate,
                        "flow_packet_rate": flow.flow_packet_rate,
                        "pkt_size_avg": flow.pkt_size_avg,
                        "down_up_ratio": flow.down_up_ratio,
                        "is_anomaly": is_anomaly,
                        "anomaly_score": result["anomaly_score"],
                        "model_name": result["model_metadata"].get("model_name"),
                        "raw_features": flow.to_dict_features(),
                    }
                    db_event = await repo.create_event(event_data)

                    if is_threat:
                        self.alerts_generated += 1
                        alert_data = {
                            "event_id": db_event.id,
                            "severity": result["severity"],
                            "threat_type": result["threat_type"],
                            "title": result["title"],
                            "description": result["description"],
                            "source_ip": flow.source_ip,
                            "destination_ip": flow.destination_ip,
                            "source_port": flow.source_port,
                            "destination_port": flow.destination_port,
                            "protocol": flow.protocol,
                            "anomaly_score": result["anomaly_score"],
                            "confidence": result["composite_score"],
                            "model_name": result["model_metadata"].get("model_name"),
                            "model_version": result["model_metadata"].get("model_version"),
                            "explanation": result["explanation"],
                            "status": "NEW"
                        }
                        alert_record = await repo.create_alert(alert_data)

                    await session.commit()

                # Dispatch live update over WebSockets
                if self.broadcast_callback:
                    ws_payload = {
                        "type": "TELEMETRY_EVENT",
                        "event": {
                            "id": db_event.id,
                            "source_ip": flow.source_ip,
                            "destination_ip": flow.destination_ip,
                            "protocol": flow.protocol,
                            "flow_duration": flow.flow_duration,
                            "flow_bytes": flow.flow_bytes,
                            "is_anomaly": is_anomaly,
                            "anomaly_score": result["anomaly_score"],
                            "timestamp": time.time(),
                        },
                        "alert": {
                            "id": alert_record.id,
                            "severity": alert_record.severity,
                            "title": alert_record.title,
                            "threat_type": alert_record.threat_type,
                            "source_ip": alert_record.source_ip,
                            "destination_ip": alert_record.destination_ip,
                            "anomaly_score": alert_record.anomaly_score,
                            "timestamp": time.time(),
                        } if alert_record else None,
                        "stats": {
                            "events_processed": self.events_processed,
                            "anomalies_detected": self.anomalies_detected,
                            "alerts_generated": self.alerts_generated,
                            "latency_ms": self.last_latency_ms,
                        }
                    }
                    await self.broadcast_callback(ws_payload)

                self.event_queue.task_done()
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Error processing telemetry flow: %s", e)
                await asyncio.sleep(0.1)

    def get_health(self) -> Dict[str, Any]:
        """Returns health indicators and operational telemetry stats."""
        return {
            "is_running": self.is_running,
            "telemetry_mode": self.telemetry_mode,
            "events_processed": self.events_processed,
            "anomalies_detected": self.anomalies_detected,
            "alerts_generated": self.alerts_generated,
            "dropped_events": self.dropped_events,
            "queue_size": self.event_queue.qsize(),
            "average_latency_ms": self.average_latency_ms,
            "last_latency_ms": self.last_latency_ms,
            "active_model": self.engine.active_model_type,
            "zeek_collector_healthy": self.zeek_tailer.is_healthy if self.zeek_tailer else (self.telemetry_mode == "sample")
        }


# Global singleton pipeline instance
pipeline_instance = DetectionPipeline()
