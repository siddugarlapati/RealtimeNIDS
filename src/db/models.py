"""
SQLAlchemy Database Models for AI-IDS.
Includes NetworkEvent, SecurityAlert, ModelMetadata, ModelEvaluation, AuditLog, and User.
"""
import uuid
from datetime import datetime
from typing import Optional, Dict, Any
from sqlalchemy import (
    Column, Integer, String, Float, Boolean, DateTime, Text, JSON, ForeignKey, Index
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


class NetworkEvent(Base):
    """Network flow record with extracted telemetry and anomaly indicators."""
    __tablename__ = "network_events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_uuid = Column(String(36), default=lambda: str(uuid.uuid4()), unique=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)

    source_ip = Column(String(45), index=True, nullable=False)
    destination_ip = Column(String(45), index=True, nullable=False)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(10), default="TCP", index=True)
    service = Column(String(32), nullable=True)
    conn_state = Column(String(16), nullable=True)

    flow_duration = Column(Float, nullable=False)
    flow_bytes = Column(Float, nullable=False)
    flow_byte_rate = Column(Float, nullable=False)
    flow_packet_rate = Column(Float, nullable=False)
    pkt_size_avg = Column(Float, nullable=False)
    down_up_ratio = Column(Float, nullable=False)

    is_anomaly = Column(Boolean, default=False, index=True)
    anomaly_score = Column(Float, default=0.0, index=True)
    model_name = Column(String(64), nullable=True)

    raw_features = Column(JSON, nullable=True)

    # Relationships
    alerts = relationship("SecurityAlert", back_populates="event", cascade="all, delete-orphan")

    __table_args__ = (
        Index("idx_events_ip_time", "source_ip", "destination_ip", "timestamp"),
    )


class SecurityAlert(Base):
    """Correlated security alert triggered by anomaly detection or rule signatures."""
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    alert_uuid = Column(String(36), default=lambda: str(uuid.uuid4()), unique=True, index=True)
    event_id = Column(Integer, ForeignKey("network_events.id", ondelete="SET NULL"), nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)

    severity = Column(String(20), default="MEDIUM", index=True)  # INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL
    threat_type = Column(String(32), default="anomaly", index=True)  # anomaly, signature, hybrid
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=False)

    source_ip = Column(String(45), index=True, nullable=False)
    destination_ip = Column(String(45), index=True, nullable=False)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(10), default="TCP")

    anomaly_score = Column(Float, default=0.0)
    confidence = Column(Float, default=0.0)
    model_name = Column(String(64), nullable=True)
    model_version = Column(String(32), nullable=True)

    # Explainability payload: feature deviations, baseline, analyst suggestions
    explanation = Column(JSON, nullable=True)

    # Analyst Triage
    status = Column(String(20), default="NEW", index=True)  # NEW, INVESTIGATING, RESOLVED, FALSE_POSITIVE
    analyst_notes = Column(Text, nullable=True)
    reviewed_by = Column(String(64), nullable=True)
    reviewed_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    event = relationship("NetworkEvent", back_populates="alerts")


class ModelMetadataRecord(Base):
    """Tracks deployed model versions, hyperparameters, and thresholds."""
    __tablename__ = "model_metadata"

    id = Column(Integer, primary_key=True, autoincrement=True)
    model_id = Column(String(64), unique=True, index=True)
    name = Column(String(128), nullable=False)
    model_type = Column(String(64), nullable=False)  # isolation_forest, autoencoder
    version = Column(String(32), nullable=False)
    is_active = Column(Boolean, default=False, index=True)
    threshold = Column(Float, nullable=False)
    calibration_quantile = Column(Float, default=0.95)
    feature_schema_version = Column(String(32), nullable=False)
    training_dataset = Column(String(255), default="CIC-IDS Benign Split")
    feature_columns = Column(JSON, nullable=False)
    metrics_summary = Column(JSON, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class ModelEvaluationRecord(Base):
    """Historical benchmark evaluation runs and confusion matrices."""
    __tablename__ = "model_evaluations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    evaluation_uuid = Column(String(36), default=lambda: str(uuid.uuid4()), unique=True)
    model_id = Column(String(64), index=True, nullable=False)
    model_name = Column(String(128), nullable=False)
    dataset_name = Column(String(128), nullable=False)
    accuracy = Column(Float, nullable=False)
    precision = Column(Float, nullable=False)
    recall = Column(Float, nullable=False)
    f1_score = Column(Float, nullable=False)
    false_positive_rate = Column(Float, nullable=False)
    false_negative_rate = Column(Float, nullable=False)
    inference_latency_us = Column(Float, nullable=False)
    confusion_matrix = Column(JSON, nullable=False)
    total_samples = Column(Integer, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class AuditLog(Base):
    """Immutable audit trail for security operations and configuration changes."""
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    username = Column(String(64), index=True, nullable=False)
    action = Column(String(64), nullable=False)
    resource_type = Column(String(64), nullable=False)
    resource_id = Column(String(64), nullable=True)
    details = Column(JSON, nullable=True)
    ip_address = Column(String(45), nullable=True)


class User(Base):
    """User accounts for role-based administrative and analyst access."""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    username = Column(String(64), unique=True, index=True, nullable=False)
    hashed_password = Column(String(255), nullable=False)
    role = Column(String(20), default="analyst")  # admin, analyst, viewer
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)
