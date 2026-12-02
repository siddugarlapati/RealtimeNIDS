"""
Flow replay engine for offline evaluation and historical scenario reproduction.
Supports dataset CSVs, pre-captured Zeek logs, and synthetic burst scenarios.
"""
import asyncio
import time
import logging
from typing import Dict, Any, Optional, Callable, Awaitable
import pandas as pd

from src.data.dataset_loader import load_cic_dataset, generate_synthetic_benchmark

logger = logging.getLogger("ai_ids.replay")


class ReplayEngine:
    """Manages controllable event replay for offline evaluation and training validation."""

    def __init__(self):
        self.is_running = False
        self.is_paused = False
        self.speed_multiplier = 1.0
        self.total_events = 0
        self.replayed_events = 0
        self.start_time: Optional[float] = None
        self._task: Optional[asyncio.Task] = None

    async def start_replay(
        self,
        dataset_path: Optional[str] = None,
        speed: float = 2.0,
        event_callback: Optional[Callable[[Dict[str, Any]], Awaitable[None]]] = None,
        max_events: Optional[int] = 500
    ):
        """Starts asynchronous flow replay."""
        if self.is_running:
            return {"status": "already_running", "replayed": self.replayed_events}

        self.speed_multiplier = max(speed, 0.1)
        self.is_running = True
        self.is_paused = False
        self.replayed_events = 0
        self.start_time = time.time()

        # Load replay dataset
        if dataset_path:
            X, y = load_cic_dataset(dataset_path, sample_size=max_events)
        else:
            X, y = generate_synthetic_benchmark(n_benign=int(max_events * 0.8), n_attack=int(max_events * 0.2))

        self.total_events = len(X)
        self._task = asyncio.create_task(self._run_loop(X, event_callback))
        return {
            "status": "started",
            "total_events": self.total_events,
            "speed": self.speed_multiplier
        }

    async def _run_loop(self, X: pd.DataFrame, callback: Optional[Callable]):
        try:
            delay = 0.5 / self.speed_multiplier
            for idx, row in X.iterrows():
                if not self.is_running:
                    break

                while self.is_paused and self.is_running:
                    await asyncio.sleep(0.5)

                flow_dict = row.to_dict()
                flow_dict["timestamp"] = time.time()

                if callback:
                    await callback(flow_dict)

                self.replayed_events += 1
                await asyncio.sleep(delay)
        except Exception as e:
            logger.error("Error during flow replay: %s", e)
        finally:
            self.is_running = False

    def stop_replay(self) -> Dict[str, Any]:
        self.is_running = False
        if self._task and not self._task.done():
            self._task.cancel()
        return {
            "status": "stopped",
            "total_replayed": self.replayed_events,
            "total_events": self.total_events
        }

    def get_status(self) -> Dict[str, Any]:
        return {
            "is_running": self.is_running,
            "is_paused": self.is_paused,
            "replayed_events": self.replayed_events,
            "total_events": self.total_events,
            "speed_multiplier": self.speed_multiplier,
            "progress_percent": round((self.replayed_events / max(self.total_events, 1)) * 100, 1)
        }
