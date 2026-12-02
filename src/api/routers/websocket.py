"""
WebSocket router and connection manager for live dashboard event streaming.
"""
import logging
from typing import Set, Dict, Any
from fastapi import APIRouter, WebSocket, WebSocketDisconnect

logger = logging.getLogger("ai_ids.ws")
router = APIRouter(tags=["WebSockets"])


class ConnectionManager:
    """Manages active WebSocket client connections for real-time telemetry broadcast."""

    def __init__(self):
        self.active_connections: Set[WebSocket] = set()

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.add(websocket)
        logger.info("New WebSocket client connected (%d active)", len(self.active_connections))

    def disconnect(self, websocket: WebSocket):
        self.active_connections.discard(websocket)
        logger.info("WebSocket client disconnected (%d active)", len(self.active_connections))

    async def broadcast(self, message: Dict[str, Any]):
        """Pushes event payload to all currently connected dashboard clients."""
        disconnected = set()
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except Exception:
                disconnected.add(connection)

        for dead_conn in disconnected:
            self.active_connections.discard(dead_conn)


ws_manager = ConnectionManager()


@router.websocket("/ws/telemetry")
async def websocket_telemetry_endpoint(websocket: WebSocket):
    """Client endpoint for subscribing to live telemetry and detection alerts."""
    await ws_manager.connect(websocket)
    try:
        while True:
            # Keepalive listener / handle ping
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_text("pong")
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception as e:
        logger.warning("WebSocket connection terminated: %s", e)
        ws_manager.disconnect(websocket)
