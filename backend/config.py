"""Configuration module for AI Cybersecurity Log Investigation Platform."""
from typing import Optional
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""
    
    ENVIRONMENT: str = "development"
    DATABASE_URL: str = "sqlite:///./cybersec_investigation.db"
    AI_PROVIDER: str = "offline_mock"  # 'offline_mock' | 'gemini' | 'openai'
    GEMINI_API_KEY: Optional[str] = None
    OPENAI_API_KEY: Optional[str] = None
    
    CORRELATION_WINDOW_MINUTES: int = 15
    PIVOTAL_EVIDENCE_MAX_EVENTS: int = 30
    ML_ANOMALY_MIN_EVENTS: int = 20
    MAX_UPLOAD_SIZE_MB: int = 50

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()
