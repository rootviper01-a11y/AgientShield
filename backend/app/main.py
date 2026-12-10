"""
AgentShield Backend — FastAPI Application Factory

Responsibilities:
- Instantiate the FastAPI app
- Register startup/shutdown lifespan events (DB pool, Redis)
- Mount all routers under their correct prefixes
- Register global exception handlers
- Configure structured logging
- Serve /health without authentication
"""

from __future__ import annotations

import logging
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from urllib.parse import parse_qsl, urlencode

import structlog
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import IntegrityError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.base import RequestResponseEndpoint
from starlette.responses import Response

from app.config import get_settings
from app.core.errors import AgentShieldError
from app.core.middleware import RequestBodyLimitMiddleware
from app.core.redis_client import close_redis, get_redis, init_redis
from app.db.session import check_db, close_db, init_db

settings = get_settings()

# ---------------------------------------------------------------
# Structured logging setup
# ---------------------------------------------------------------
structlog.configure(
    processors=[
        structlog.processors.TimeStamper(fmt="iso", utc=True),
        structlog.processors.add_log_level,
        structlog.processors.StackInfoRenderer(),
        structlog.processors.format_exc_info,
        structlog.processors.JSONRenderer(),
    ],
    wrapper_class=structlog.make_filtering_bound_logger(
        getattr(logging, settings.log_level.upper(), logging.INFO)
    ),
    logger_factory=structlog.PrintLoggerFactory(),
    cache_logger_on_first_use=True,
)
log = structlog.get_logger(__name__)

# ---------------------------------------------------------------
# Access-log credential redaction
# ---------------------------------------------------------------
# Uvicorn's access logger records the full request target, including the query
# string. The GitHub OAuth callback carries single-use credentials (``code`` and
# ``state``) there; they must never reach the logs. Redact those parameter values
# on every access-log record while preserving the rest of the request target.
_SENSITIVE_QUERY_PARAMS = frozenset({"code", "state"})


def _redact_access_path(path: str) -> str:
    base, sep, query = path.partition("?")
    if not sep:
        return path
    pairs = parse_qsl(query, keep_blank_values=True)
    if not any(key in _SENSITIVE_QUERY_PARAMS for key, _ in pairs):
        return path
    redacted = urlencode(
        [(key, "REDACTED" if key in _SENSITIVE_QUERY_PARAMS else value) for key, value in pairs]
    )
    return f"{base}?{redacted}"


class _AccessLogRedactionFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, dict):
            path = args.get("full_path")
            if isinstance(path, str):
                args["full_path"] = _redact_access_path(path)
        elif isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            record.args = (*args[:2], _redact_access_path(args[2]), *args[3:])
        return True


logging.getLogger("uvicorn.access").addFilter(_AccessLogRedactionFilter())


# ---------------------------------------------------------------
# Lifespan: DB pool + Redis connection setup/teardown
# ---------------------------------------------------------------
@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    log.info("agentshield.startup", environment=settings.environment.value)
    await init_db()
    await init_redis()
    log.info("agentshield.ready")
    yield
    log.info("agentshield.shutdown")
    await close_db()
    await close_redis()


# ---------------------------------------------------------------
# App factory
# ---------------------------------------------------------------
def create_app() -> FastAPI:
    app = FastAPI(
        title="AgentShield",
        description="Autonomous AI Agent Permission Firewall",
        version="0.1.0",
        # Disable auto-generated docs in production to reduce attack surface
        docs_url="/docs" if settings.is_development else None,
        redoc_url="/redoc" if settings.is_development else None,
        openapi_url="/openapi.json" if settings.is_development else None,
        lifespan=lifespan,
    )

    # -----------------------------------------------------------
    # CORS (only allow configured origins)
    # -----------------------------------------------------------
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.allowed_origins,
        allow_credentials=True,  # Needed for session cookies
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Content-Type",
            "X-Request-ID",
            "X-CSRF-Token",
            "X-Agent-ID",
            "X-Agent-API-Key",
        ],
        expose_headers=["X-Request-ID"],
    )

    # -----------------------------------------------------------
    # Routers
    # -----------------------------------------------------------
    from app.api.router import router as api_router
    from app.auth.router import router as auth_router
    from app.gateway.router import router as gateway_router
    from app.integrations.github.adapters import register_github_adapters
    from app.integrations.github.router import webhook_router as github_webhook_router

    # Register GitHub tools as gateway adapters. They execute only through the
    # central gateway's single path; registration grants no execution rights.
    register_github_adapters()

    app.include_router(auth_router, prefix="/auth", tags=["Authentication"])
    app.include_router(api_router, prefix="/api/v1", tags=["Admin API"])
    app.include_router(gateway_router, prefix="/gateway/v1", tags=["Security Gateway"])
    # Public, HMAC-verified GitHub webhook receiver (no session auth; signature
    # is the trust boundary). Mounted outside the admin API.
    app.include_router(github_webhook_router, prefix="/webhooks/github", tags=["GitHub Webhooks"])

    # -----------------------------------------------------------
    # Health endpoint (no auth required)
    # -----------------------------------------------------------
    @app.get("/health", tags=["Health"], include_in_schema=True)
    async def health() -> dict[str, str]:
        return {"status": "ok", "service": "agentshield"}

    @app.get("/health/ready", tags=["Health"], include_in_schema=True)
    async def readiness() -> JSONResponse:
        try:
            await check_db()
            await get_redis().ping()
        except Exception as exc:
            log.warning("agentshield.not_ready", error_type=type(exc).__name__)
            return JSONResponse(status_code=503, content={"status": "not_ready"})
        return JSONResponse(status_code=200, content={"status": "ready"})

    @app.middleware("http")
    async def request_context(request: Request, call_next: RequestResponseEndpoint) -> Response:
        incoming = request.headers.get("X-Request-ID", "")
        request_id = (
            incoming[:64]
            if incoming and all(ch.isalnum() or ch in "-_" for ch in incoming[:64])
            else str(uuid.uuid4())
        )
        request.state.request_id = request_id
        content_length = request.headers.get("content-length")
        if (
            content_length
            and content_length.isdigit()
            and int(content_length) > settings.max_request_body_bytes
        ):
            oversized = JSONResponse(
                status_code=413,
                content={
                    "error": {
                        "code": "PAYLOAD_TOO_LARGE",
                        "message": "Request body exceeds the allowed size.",
                    },
                    "request_id": request_id,
                },
            )
            oversized.headers["X-Request-ID"] = request_id
            return oversized
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        return response

    # Added last so it wraps everything else: a streamed body with no Content-Length
    # must be capped before any route buffers it, including the MCP JSON-RPC parser.
    app.add_middleware(RequestBodyLimitMiddleware, max_body_bytes=settings.max_request_body_bytes)

    # -----------------------------------------------------------
    # Global exception handlers
    # -----------------------------------------------------------
    @app.exception_handler(AgentShieldError)
    async def agentshield_error_handler(request: Request, exc: AgentShieldError) -> JSONResponse:
        log.warning(
            "agentshield.handled_error",
            code=exc.code,
            status_code=exc.status_code,
            path=request.url.path,
        )
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {"code": exc.code, "message": exc.message},
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        fields = [
            ".".join(str(part) for part in error.get("loc", ()))[:128]
            for error in exc.errors()[:20]
        ]
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Request validation failed.",
                    "fields": fields,
                },
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        messages = {
            400: "The request is invalid.",
            401: "Authentication required.",
            403: "Access is forbidden.",
            404: "The requested resource was not found.",
            405: "The method is not allowed.",
            429: "Too many requests.",
        }
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": "HTTP_ERROR",
                    "message": messages.get(exc.status_code, "The request could not be completed."),
                },
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    @app.exception_handler(IntegrityError)
    async def integrity_error_handler(request: Request, exc: IntegrityError) -> JSONResponse:
        log.warning(
            "agentshield.constraint_conflict",
            path=request.url.path,
            request_id=getattr(request.state, "request_id", None),
        )
        return JSONResponse(
            status_code=409,
            content={
                "error": {
                    "code": "CONFLICT",
                    "message": "A resource with this identifier already exists.",
                },
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        # Keep error details out of logs; return a generic client response.
        log.error(
            "agentshield.unhandled_error",
            path=request.url.path,
            error_type=type(exc).__name__,
        )
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": "An internal error occurred. Please contact support.",
                },
                "request_id": getattr(request.state, "request_id", None),
            },
        )

    return app


# Module-level app instance (used by uvicorn and tests)
app = create_app()
