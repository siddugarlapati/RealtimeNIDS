"""
FastAPI Main Application Entry Point for AI-IDS.
Assembles routers, CORS middleware, lifespan events, and static dashboard assets.
"""
import os
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

from src.config import settings
from src.db.session import init_db
from src.collector.pipeline import pipeline_instance
from src.api.routers.websocket import ws_manager, router as ws_router
from src.api.routers.auth import router as auth_router
from src.api.routers.health import router as health_router
from src.api.routers.alerts import router as alerts_router
from src.api.routers.events import router as events_router
from src.api.routers.models import router as models_router
from src.api.routers.replay import router as replay_router
from src.api.routers.evaluations import router as eval_router

logging.basicConfig(level=getattr(logging, settings.LOG_LEVEL.upper(), logging.INFO))
logger = logging.getLogger("ai_ids")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle manager handling database setup and pipeline worker activation."""
    logger.info("Initializing AI-IDS backend service...")
    await init_db()

    # Wire pipeline broadcast to WebSocket manager
    pipeline_instance.broadcast_callback = ws_manager.broadcast

    # Start detection pipeline in background
    await pipeline_instance.start()
    logger.info("AI-IDS detection pipeline operational.")

    yield

    logger.info("Shutting down AI-IDS backend service...")
    await pipeline_instance.stop()
    logger.info("Shutdown complete.")


app = FastAPI(
    title="RealTimeNIDS - AI Intrusion Detection System API",
    description="Enterprise Network Anomaly Detection System with Hybrid AI (Isolation Forest & Deep Autoencoders)",
    version="2.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan
)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# API Routers under /api/v1
API_PREFIX = "/api/v1"
app.include_router(health_router, prefix=API_PREFIX)
app.include_router(auth_router, prefix=API_PREFIX)
app.include_router(alerts_router, prefix=API_PREFIX)
app.include_router(events_router, prefix=API_PREFIX)
app.include_router(models_router, prefix=API_PREFIX)
app.include_router(replay_router, prefix=API_PREFIX)
app.include_router(eval_router, prefix=API_PREFIX)
app.include_router(ws_router)

# Mount Frontend static files if built
frontend_dist = settings.BASE_DIR / "frontend" / "dist"
if frontend_dist.exists() and (frontend_dist / "index.html").exists():
    app.mount("/assets", StaticFiles(directory=str(frontend_dist / "assets")), name="assets")

    @app.get("/{full_path:path}")
    async def serve_spa(full_path: str):
        file_path = frontend_dist / full_path
        if file_path.exists() and file_path.is_file():
            return FileResponse(file_path)
        return FileResponse(frontend_dist / "index.html")
else:
    @app.get("/")
    async def root_status():
        return {
            "message": "AI-IDS Backend Operational",
            "docs": "/docs",
            "version": "2.0.0",
            "mode": settings.TELEMETRY_MODE
        }
