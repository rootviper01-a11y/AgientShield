"""
AgentShield Backend — Application Settings

All configuration is loaded from environment variables (and .env file in dev).
Never hardcode secrets. Never use default values for security-critical settings
in production (they raise immediately if unset).
"""

from __future__ import annotations

import ipaddress
from enum import Enum
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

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
    # Hard cap on total session age, enforced even while continuously active.
    # Must be >= both idle TTLs; refresh never resets it.
    session_absolute_ttl_seconds: int = 86_400  # 24 hours

    # ---------------------------------------------------------------
    # Account lockout (per account, in addition to the per-IP login bucket)
    # ---------------------------------------------------------------
    account_lockout_max_failures: int = 5
    account_lockout_seconds: int = 900

    # ---------------------------------------------------------------
    # MFA (TOTP)
    # ---------------------------------------------------------------
    mfa_recovery_code_count: int = 10
    mfa_verify_rate_limit_per_minute: int = 10
    # Lifetime of the half-authenticated session issued after password success
    # while TOTP verification is still pending. Kept short to bound exposure.
    mfa_pending_ttl_seconds: int = 300

    # ---------------------------------------------------------------
    # Audit-chain anchoring
    # ---------------------------------------------------------------
    # Directory for the local write-once anchor provider. Unset = anchoring is
    # not configured; the provider interface still exists for external stores.
    audit_anchor_dir: str | None = None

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
    # Aggregate ceiling across every agent in one organization, so a tenant cannot
    # evade the per-agent limit by minting more agents. Defaults to four agents'
    # worth of per-minute calls.
    rate_limit_gateway_tenant_per_minute: int = 400

    # ---------------------------------------------------------------
    # Concurrent execution caps (enforced before the adapter runs)
    # ---------------------------------------------------------------
    gateway_max_concurrent_executions_per_agent: int = 5
    gateway_max_concurrent_executions_per_tenant: int = 20

    # ---------------------------------------------------------------
    # GitHub integration (GitHub App, installation-level permissions)
    # ---------------------------------------------------------------
    # The App private key and webhook secret are deployment secrets supplied via
    # the environment; they are never persisted in the database or logged.
    # Installation access tokens are minted on demand and cached encrypted.
    github_app_id: str | None = None
    github_app_slug: str | None = None
    github_app_private_key: str | None = None
    github_webhook_secret: str | None = None
    # Optional dedicated Fernet key. When unset, a key is derived from SECRET_KEY
    # via HKDF-SHA256 with a GitHub-specific label (see app/core/crypto.py).
    github_token_encryption_key: str | None = None
    github_api_base_url: str = "https://api.github.com"
    # Public backend URL GitHub redirects to after an App installation. Must be
    # registered as the App's callback URL. Used only to build/validate the flow.
    github_callback_url: str | None = None
    # GitHub App user-to-server OAuth (STEP 7.2). The Client ID is distinct from
    # the App ID; the Client Secret is a server-side secret used only to exchange
    # the authorization code and is never logged, persisted, or returned.
    github_client_id: str | None = None
    github_client_secret: str | None = None
    # OAuth code-exchange host (github.com), kept separate from the REST API base.
    github_oauth_base_url: str = "https://github.com"
    github_http_timeout_seconds: int = 15
    github_max_retries: int = 2
    # Refresh a cached installation token this many seconds before it expires.
    github_token_expiry_margin_seconds: int = 120
    # Bound on repository discovery pagination so a huge installation cannot
    # exhaust memory or the request budget.
    github_max_repository_pages: int = 20

    # Request / dependency resource bounds
    max_request_body_bytes: int = 1_048_576

    # ---------------------------------------------------------------
    # CORS
    # ---------------------------------------------------------------
    allowed_origins: list[str] = ["http://localhost:3000"]

    # ---------------------------------------------------------------
    # Trusted reverse proxies
    # ---------------------------------------------------------------
    # Empty means "trust no forwarding header": the socket peer is the caller.
    # Populate with the exact address or CIDR of each reverse proxy that terminates
    # client connections in front of this service. Catch-all ranges are rejected.
    trusted_proxies: list[str] = []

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

    @field_validator("session_absolute_ttl_seconds")
    @classmethod
    def absolute_ttl_is_bounded(cls, value: int) -> int:
        if not 300 <= value <= 2_592_000:
            raise ValueError("SESSION_ABSOLUTE_TTL_SECONDS must be between 300 and 2592000 seconds")
        return value

    @field_validator("account_lockout_max_failures")
    @classmethod
    def lockout_threshold_is_bounded(cls, value: int) -> int:
        if not 1 <= value <= 100:
            raise ValueError("ACCOUNT_LOCKOUT_MAX_FAILURES must be between 1 and 100")
        return value

    @field_validator("account_lockout_seconds")
    @classmethod
    def lockout_duration_is_bounded(cls, value: int) -> int:
        if not 60 <= value <= 86_400:
            raise ValueError("ACCOUNT_LOCKOUT_SECONDS must be between 60 and 86400 seconds")
        return value

    @field_validator("mfa_recovery_code_count")
    @classmethod
    def recovery_code_count_is_bounded(cls, value: int) -> int:
        if not 1 <= value <= 50:
            raise ValueError("MFA_RECOVERY_CODE_COUNT must be between 1 and 50")
        return value

    @field_validator("mfa_verify_rate_limit_per_minute")
    @classmethod
    def mfa_rate_limit_is_bounded(cls, value: int) -> int:
        if not 1 <= value <= 1_000:
            raise ValueError("MFA_VERIFY_RATE_LIMIT_PER_MINUTE must be between 1 and 1000")
        return value

    @field_validator("mfa_pending_ttl_seconds")
    @classmethod
    def mfa_pending_ttl_is_bounded(cls, value: int) -> int:
        if not 60 <= value <= 900:
            raise ValueError("MFA_PENDING_TTL_SECONDS must be between 60 and 900 seconds")
        return value

    @field_validator(
        "gateway_max_concurrent_executions_per_agent",
        "gateway_max_concurrent_executions_per_tenant",
    )
    @classmethod
    def concurrency_cap_is_bounded(cls, value: int) -> int:
        if not 1 <= value <= 10_000:
            raise ValueError("Concurrency caps must be between 1 and 10000")
        return value

    @field_validator("github_http_timeout_seconds")
    @classmethod
    def github_timeout_is_bounded(cls, value: int) -> int:
        if not 1 <= value <= 120:
            raise ValueError("GITHUB_HTTP_TIMEOUT_SECONDS must be between 1 and 120")
        return value

    @field_validator("github_max_retries")
    @classmethod
    def github_retries_are_bounded(cls, value: int) -> int:
        if not 0 <= value <= 5:
            raise ValueError("GITHUB_MAX_RETRIES must be between 0 and 5")
        return value

    @field_validator("github_token_expiry_margin_seconds")
    @classmethod
    def github_token_margin_is_bounded(cls, value: int) -> int:
        if not 0 <= value <= 600:
            raise ValueError("GITHUB_TOKEN_EXPIRY_MARGIN_SECONDS must be between 0 and 600")
        return value

    @field_validator("github_max_repository_pages")
    @classmethod
    def github_repository_pages_are_bounded(cls, value: int) -> int:
        if not 1 <= value <= 100:
            raise ValueError("GITHUB_MAX_REPOSITORY_PAGES must be between 1 and 100")
        return value

    @field_validator("github_api_base_url")
    @classmethod
    def github_api_base_url_is_valid(cls, value: str) -> str:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise ValueError("GITHUB_API_BASE_URL must be an absolute http(s) URL")
        return value.rstrip("/")

    @field_validator("github_oauth_base_url")
    @classmethod
    def github_oauth_base_url_is_valid(cls, value: str) -> str:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.netloc:
            raise ValueError("GITHUB_OAUTH_BASE_URL must be an absolute http(s) URL")
        return value.rstrip("/")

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

    @field_validator("trusted_proxies")
    @classmethod
    def trusted_proxies_are_explicit(cls, value: list[str]) -> list[str]:
        networks: list[str] = []
        for entry in value:
            text = entry.strip()
            if not text:
                continue
            if text in {"*", "all", "any"}:
                raise ValueError("Wildcard TRUSTED_PROXIES entries are not allowed")
            try:
                network = ipaddress.ip_network(text, strict=False)
            except ValueError as exc:
                raise ValueError(
                    f"TRUSTED_PROXIES entry {text!r} is not a valid IP address or CIDR network"
                ) from exc
            if network.prefixlen == 0:
                raise ValueError(
                    f"TRUSTED_PROXIES entry {text!r} trusts every client; "
                    "list the exact proxy addresses instead"
                )
            networks.append(str(network))
        return networks

    @model_validator(mode="after")
    def absolute_ttl_covers_idle_ttl(self) -> Settings:
        if self.session_absolute_ttl_seconds < max(
            self.session_ttl_seconds, self.admin_session_ttl_seconds
        ):
            raise ValueError(
                "SESSION_ABSOLUTE_TTL_SECONDS must be >= SESSION_TTL_SECONDS and "
                "ADMIN_SESSION_TTL_SECONDS; the absolute cap cannot be shorter than idle expiry"
            )
        return self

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
            # Reject known development database passwords so a copied dev .env
            # cannot silently reach a production deployment.
            dev_passwords = {"changeme", "changeme2", "postgres_root_changeme"}
            if urlsplit(str(self.database_url)).password in dev_passwords:
                raise ValueError(
                    "Production DATABASE_URL uses a development default password; "
                    "set AGENTSHIELD_DB_PASSWORD to a generated secret"
                )
            if urlsplit(str(self.database_url_sync)).password in dev_passwords:
                raise ValueError(
                    "Production DATABASE_URL_SYNC uses a development default password; "
                    "set MIGRATOR_DB_PASSWORD to a generated secret"
                )
            if not urlsplit(str(self.redis_url)).password:
                raise ValueError(
                    "Production REDIS_URL must require authentication (redis://:password@host)"
                )
            if self.github_enabled:
                if not self.github_api_base_url.startswith("https://"):
                    raise ValueError("Production GITHUB_API_BASE_URL must use HTTPS")
                pem = self.github_app_private_key_pem or ""
                if "BEGIN" not in pem or "PRIVATE KEY" not in pem:
                    raise ValueError(
                        "Production GITHUB_APP_PRIVATE_KEY must be a PEM-encoded private key"
                    )
                if self.github_webhook_secret is not None and len(self.github_webhook_secret) < 16:
                    raise ValueError(
                        "Production GITHUB_WEBHOOK_SECRET must be at least 16 characters"
                    )
                if self.github_user_oauth_enabled and not self.github_oauth_base_url.startswith(
                    "https://"
                ):
                    raise ValueError("Production GITHUB_OAUTH_BASE_URL must use HTTPS")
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

    @property
    def github_enabled(self) -> bool:
        """True when the GitHub App identity needed to mint tokens is configured."""
        return bool(self.github_app_id and self.github_app_private_key)

    @property
    def github_user_oauth_enabled(self) -> bool:
        """True when user-to-server OAuth (Client ID + Secret) is configured.

        Installation binding requires this: without it the initiating GitHub user
        cannot be independently verified, so binding fails closed (STEP 7.2).
        """
        return bool(self.github_client_id and self.github_client_secret)

    @property
    def github_app_private_key_pem(self) -> str | None:
        """The App private key with env-escaped newlines restored to a valid PEM."""
        key = self.github_app_private_key
        if not key:
            return None
        return key.replace("\\n", "\n")


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """
    Return the cached application settings singleton.
    Use FastAPI dependency injection: Depends(get_settings)
    """
    return Settings()
