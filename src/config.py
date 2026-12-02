"""
Configuration management for AI-IDS using Pydantic Settings.
Loads environment variables safely with strict validation and sane defaults.
"""
from typing import List, Optional
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field, field_validator


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    # Server settings
    PORT: int = Field(default=8000)
    HOST: str = Field(default="0.0.0.0")
    ENVIRONMENT: str = Field(default="development")
    LOG_LEVEL: str = Field(default="INFO")

    # Security & Auth
    SECRET_KEY: str = Field(default="ids_secret_key_minimum_32_characters_long_super_secure")
    ALGORITHM: str = Field(default="HS256")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=1440)
    ADMIN_USERNAME: str = Field(default="admin")
    ADMIN_PASSWORD: str = Field(default="admin_secure_pass_ids_2026")
    ALLOWED_ORIGINS: str = Field(default="http://localhost:5173,http://localhost:3000,http://127.0.0.1:5173,http://127.0.0.1:3000")

    # Database
    DATABASE_URL: str = Field(default="postgresql+psycopg://garlapati@localhost:5432/ai_ids")

    # Telemetry
    TELEMETRY_MODE: str = Field(default="sample")  # sample, zeek, replay
    ZEEK_LOG_PATH: str = Field(default="/usr/local/var/logs/current/conn.log")
    NETWORK_INTERFACE: str = Field(default="en0")

    # AI Models
    DEFAULT_MODEL: str = Field(default="isolation_forest")  # isolation_forest, autoencoder
    IFOREST_MODEL_PATH: str = Field(default="models/isolation_forest.joblib")
    AUTOENCODER_MODEL_PATH: str = Field(default="models/autoencoder.pt")
    CALIBRATION_QUANTILE: float = Field(default=0.95)
    SCORE_THRESHOLD: float = Field(default=0.65)
    RECONSTRUCTION_THRESHOLD: float = Field(default=0.045)

    # Base directory
    BASE_DIR: Path = Field(default_factory=lambda: Path(__file__).resolve().parent.parent)

    @property
    def cors_origins(self) -> List[str]:
        if not self.ALLOWED_ORIGINS:
            return ["*"]
        return [origin.strip() for origin in self.ALLOWED_ORIGINS.split(",") if origin.strip()]

    def resolve_path(self, path_str: str) -> Path:
        p = Path(path_str)
        if p.is_absolute():
            return p
        return self.BASE_DIR / p


settings = Settings()
