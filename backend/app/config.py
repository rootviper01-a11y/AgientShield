"""
AgentShield Backend — Application Settings

All configuration is loaded from environment variables (and .env file in dev).
Never hardcode secrets. Never use default values for security-critical settings
in production (they raise immediately if unset).
"""

from __future__ import annotations

from enum import Enum
from functools import lru_cache
from pathlib import Path

from pydantic import PostgresDsn, RedisDsn, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parents[2]

# The value `.env.example` ships with. It is never a valid production secret; the
# guard below rejects it so a placeholder cannot reach a real deployment.
DEFAULT_ENV_PLACEHOLDER = "REPLACE_WITH_GENERATED_SECRET_KEY"


class Environment(str, Enum):
    DEVELOPMENT = "development"
    PRODUCTION = "production"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=PROJECT_ROOT / ".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # ---------------------------------------------------------------
    # Application
    # ---------------------------------------------------------------
    environment: Environment = Environment.DEVELOPMENT
    log_level: str = "INFO"

    # ---------------------------------------------------------------
    # Database
    # ---------------------------------------------------------------
    database_url: PostgresDsn
    database_url_sync: PostgresDsn  # Alembic only

    # ---------------------------------------------------------------
    # Redis
    # ---------------------------------------------------------------
    redis_url: RedisDsn

    # ---------------------------------------------------------------
    # Security
    # ---------------------------------------------------------------
    secret_key: str

    session_ttl_seconds: int = 28_800  # 8 hours
    admin_session_ttl_seconds: int = 14_400  # 4 hours

    # ---------------------------------------------------------------
    # Gateway thresholds
    # ---------------------------------------------------------------
    require_approval_for_risk_score_above: float = 0.7
    injection_risk_threshold: float = 0.8
    approval_ttl_seconds: int = 900
    gateway_execution_timeout_seconds: int = 30
    gateway_max_tool_arguments_bytes: int = 262_144

    # ---------------------------------------------------------------
    # Rate limiting
    # ---------------------------------------------------------------
    rate_limit_gateway_per_minute: int = 100
    rate_limit_login_per_minute: int = 10

    # Request / dependency resource bounds
    max_request_body_bytes: int = 1_048_576

    # ---------------------------------------------------------------
    # CORS
    # ---------------------------------------------------------------
    allowed_origins: list[str] = ["http://localhost:3000"]

    # ---------------------------------------------------------------
    # Validators
    # ---------------------------------------------------------------
    @field_validator("secret_key")
    @classmethod
    def secret_key_must_be_long(cls, v: str) -> str:
        if len(v) < 32:
            raise ValueError(
                "SECRET_KEY must be at least 32 characters. "
                'Generate with: python -c "import secrets; print(secrets.token_hex(32))"'
            )
        return v

    @field_validator("require_approval_for_risk_score_above", "injection_risk_threshold")
    @classmethod
    def threshold_must_be_fraction(cls, v: float) -> float:
        if not 0.0 <= v <= 1.0:
            raise ValueError("Threshold values must be between 0.0 and 1.0")
        return v

    @field_validator("max_request_body_bytes")
    @classmethod
    def request_body_limit_is_bounded(cls, value: int) -> int:
        if not 1_024 <= value <= 10_485_760:
            raise ValueError("MAX_REQUEST_BODY_BYTES must be between 1024 and 10485760")
        return value

    @field_validator("session_ttl_seconds", "admin_session_ttl_seconds")
    @classmethod
    def session_ttl_is_bounded(cls, value: int) -> int:
        if not 60 <= value <= 86_400:
            raise ValueError("Session TTL values must be between 60 and 86400 seconds")
        return value

    @field_validator("approval_ttl_seconds")
    @classmethod
    def approval_ttl_is_bounded(cls, value: int) -> int:
        if not 60 <= value <= 86_400:
            raise ValueError("APPROVAL_TTL_SECONDS must be between 60 and 86400 seconds")
        return value

    @field_validator("gateway_execution_timeout_seconds")
    @classmethod
    def execution_timeout_is_bounded(cls, value: int) -> int:
        if not 1 <= value <= 300:
            raise ValueError("GATEWAY_EXECUTION_TIMEOUT_SECONDS must be between 1 and 300")
        return value

    @field_validator("gateway_max_tool_arguments_bytes")
    @classmethod
    def tool_arguments_limit_is_bounded(cls, value: int) -> int:
        if not 1_024 <= value <= 10_485_760:
            raise ValueError("GATEWAY_MAX_TOOL_ARGUMENTS_BYTES must be between 1024 and 10485760")
        return value

    @field_validator("rate_limit_login_per_minute")
    @classmethod
    def login_rate_limit_is_positive(cls, value: int) -> int:
        if not 1 <= value <= 1_000:
            raise ValueError("RATE_LIMIT_LOGIN_PER_MINUTE must be between 1 and 1000")
        return value

    @model_validator(mode="after")
    def warn_if_development_defaults_in_production(self) -> Settings:
        if self.environment == Environment.PRODUCTION:
            if self.secret_key == DEFAULT_ENV_PLACEHOLDER:
                raise ValueError("Cannot use placeholder SECRET_KEY in production")
            if not self.allowed_origins or any(
                not origin.startswith("https://") for origin in self.allowed_origins
            ):
                raise ValueError(
                    "Production ALLOWED_ORIGINS must contain only explicit HTTPS origins"
                )
            if "*" in self.allowed_origins:
                raise ValueError("Wildcard CORS origins are not allowed in production")
        return self

    # ---------------------------------------------------------------
    # Convenience properties
    # ---------------------------------------------------------------
    @property
    def is_production(self) -> bool:
        return self.environment == Environment.PRODUCTION

    @property
    def is_development(self) -> bool:
        return self.environment == Environment.DEVELOPMENT


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """
    Return the cached application settings singleton.
    Use FastAPI dependency injection: Depends(get_settings)
    """
    return Settings()
