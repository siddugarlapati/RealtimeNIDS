"""
Flow replay management router for offline dataset evaluation.
"""
from fastapi import APIRouter, HTTPException, status
from src.collector.pipeline import pipeline_instance
from src.api.schemas import ReplayStartPayload, ReplayStatusResponse

router = APIRouter(prefix="/replay", tags=["Replay Engine"])


@router.post("/start", response_model=dict)
async def start_replay(payload: ReplayStartPayload):
    """Starts replaying network flows through the live inference and storage pipeline."""
    res = await pipeline_instance.replay_engine.start_replay(
        dataset_path=payload.dataset_path,
        speed=payload.speed,
        event_callback=pipeline_instance.ingest_event,
        max_events=payload.max_events
    )
    return res


@router.post("/stop", response_model=dict)
async def stop_replay():
    """Halts active flow replay."""
    return pipeline_instance.replay_engine.stop_replay()


@router.get("/status", response_model=ReplayStatusResponse)
async def get_replay_status():
    """Returns current replay execution progress and playback rate."""
    return ReplayStatusResponse(**pipeline_instance.replay_engine.get_status())
