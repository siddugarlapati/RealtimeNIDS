"""
Pydantic schemas for API request validation and response models.
"""
from datetime import datetime
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field, ConfigDict


# --- Auth Schemas ---
class LoginPayload(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str
    username: str


# --- Event Schemas ---
class EventResponse(BaseModel):
    id: int
    event_uuid: str
    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: str
    service: Optional[str] = None
    conn_state: Optional[str] = None
    flow_duration: float
    flow_bytes: float
    flow_byte_rate: float
    flow_packet_rate: float
    pkt_size_avg: float
    down_up_ratio: float
    is_anomaly: bool
    anomaly_score: float
    model_name: Optional[str] = None

    model_config = ConfigDict(from_attributes=True)


class EventListResponse(BaseModel):
    total: int
    skip: int
    limit: int
    events: List[EventResponse]


# --- Alert Schemas ---
class AlertResponse(BaseModel):
    id: int
    alert_uuid: str
    event_id: Optional[int] = None
    timestamp: datetime
    severity: str
    threat_type: str
    title: str
    description: str
    source_ip: str
    destination_ip: str
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: str
    anomaly_score: float
    confidence: float
    model_name: Optional[str] = None
    model_version: Optional[str] = None
    explanation: Optional[Dict[str, Any]] = None
    status: str
    analyst_notes: Optional[str] = None
    reviewed_by: Optional[str] = None
    reviewed_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class AlertListResponse(BaseModel):
    total: int
    skip: int
    limit: int
    alerts: List[AlertResponse]


class AlertUpdatePayload(BaseModel):
    status: Optional[str] = Field(None, description="NEW, INVESTIGATING, RESOLVED, FALSE_POSITIVE")
    analyst_notes: Optional[str] = None


# --- Stats Schemas ---
class DashboardStatsResponse(BaseModel):
    total_events: int
    total_anomalies: int
    total_alerts: int
    unreviewed_alerts: int
    severity_counts: Dict[str, int]
    pipeline_health: Dict[str, Any]
    recent_alerts: List[AlertResponse]


# --- Model Schemas ---
class ModelStatusResponse(BaseModel):
    active_model: str
    is_fitted: bool
    schema_version: str
    threshold: Optional[float] = None
    available_models: List[Dict[str, Any]]


class ModelActivationPayload(BaseModel):
    model_type: str = Field(..., description="isolation_forest or autoencoder")


# --- Replay Schemas ---
class ReplayStartPayload(BaseModel):
    dataset_path: Optional[str] = None
    speed: float = Field(default=2.0, ge=0.1, le=50.0)
    max_events: int = Field(default=500, ge=10, le=10000)


class ReplayStatusResponse(BaseModel):
    is_running: bool
    is_paused: bool
    replayed_events: int
    total_events: int
    speed_multiplier: float
    progress_percent: float


# --- Evaluation Schemas ---
class EvaluationRunPayload(BaseModel):
    dataset_path: Optional[str] = None
    calibration_quantile: float = Field(default=0.95, ge=0.5, le=0.999)


class EvaluationResponse(BaseModel):
    id: Optional[int] = None
    evaluation_uuid: Optional[str] = None
    dataset_name: str
    results: Dict[str, Any]
