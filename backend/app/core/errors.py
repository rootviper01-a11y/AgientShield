"""
Custom exception hierarchy for AgentShield.

Design principles:
- All application errors inherit from AgentShieldError
- Each error carries a machine-readable `code` and HTTP `status_code`
- Error messages must never include secrets, raw SQL, or stack traces
- The global handler in main.py serialises these safely
"""

from __future__ import annotations


class AgentShieldError(Exception):
    """Base class for all AgentShield application errors."""

    code: str = "INTERNAL_ERROR"
    status_code: int = 500
    message: str = "An unexpected error occurred."

    def __init__(self, message: str | None = None) -> None:
        self.message = message or self.__class__.message
        super().__init__(self.message)


# ---------------------------------------------------------------
# Authentication errors
# ---------------------------------------------------------------
class AuthenticationError(AgentShieldError):
    code = "AUTHENTICATION_FAILED"
    status_code = 401
    message = "Authentication required."


class InvalidCredentialsError(AuthenticationError):
    code = "INVALID_CREDENTIALS"
    message = "Invalid email or password."


class SessionExpiredError(AuthenticationError):
    code = "SESSION_EXPIRED"
    message = "Your session has expired. Please log in again."


class InvalidSessionError(AuthenticationError):
    code = "INVALID_SESSION"
    message = "Your session is invalid. Please log in again."


class InvalidAPIKeyError(AuthenticationError):
    code = "INVALID_API_KEY"
    message = "Invalid or missing API key."


class MfaRequiredError(AuthenticationError):
    code = "MFA_REQUIRED"
    message = "Multi-factor verification is required to complete sign-in."


class MfaVerificationError(AuthenticationError):
    code = "MFA_VERIFICATION_FAILED"
    message = "The verification code is invalid or has already been used."


# ---------------------------------------------------------------
# Authorization errors
# ---------------------------------------------------------------
class AuthorizationError(AgentShieldError):
    code = "FORBIDDEN"
    status_code = 403
    message = "You do not have permission to perform this action."


class InsufficientRoleError(AuthorizationError):
    code = "INSUFFICIENT_ROLE"
    message = "Your role does not permit this operation."


class OwnershipError(AuthorizationError):
    code = "RESOURCE_OWNERSHIP"
    message = "You do not own this resource."


class TenantSuspendedError(AuthorizationError):
    code = "TENANT_SUSPENDED"
    message = "This organization is suspended and cannot perform this operation."


# ---------------------------------------------------------------
# Resource errors
# ---------------------------------------------------------------
class NotFoundError(AgentShieldError):
    code = "NOT_FOUND"
    status_code = 404
    message = "The requested resource was not found."


class ConflictError(AgentShieldError):
    code = "CONFLICT"
    status_code = 409
    message = "A resource with this identifier already exists."


class InvalidRequestError(AgentShieldError):
    code = "INVALID_REQUEST"
    status_code = 422
    message = "The request could not be processed."


class InvalidArgumentsError(InvalidRequestError):
    code = "INVALID_ARGUMENTS"
    message = "Tool arguments must be a JSON object."


class CSRFValidationError(AgentShieldError):
    code = "CSRF_VALIDATION_FAILED"
    status_code = 403
    message = "A valid CSRF token is required."


# ---------------------------------------------------------------
# Gateway-specific errors
# ---------------------------------------------------------------
class AgentSuspendedError(AgentShieldError):
    code = "AGENT_SUSPENDED"
    status_code = 403
    message = "This agent has been suspended and cannot make tool calls."


class AgentInactiveError(AgentShieldError):
    code = "AGENT_INACTIVE"
    status_code = 403
    message = "This agent is inactive and cannot make tool calls."


class ToolNotRegisteredError(AgentShieldError):
    code = "TOOL_NOT_REGISTERED"
    status_code = 403
    message = "The requested tool is not registered or not accessible to this agent."


class PolicyUnavailableError(AgentShieldError):
    code = "POLICY_UNAVAILABLE"
    status_code = 503
    message = "Policy evaluation is unavailable; the request was denied."


class ApprovalNotExecutableError(AgentShieldError):
    code = "APPROVAL_NOT_EXECUTABLE"
    status_code = 409
    message = "This approval cannot be used to execute the tool call."


class ApprovalBindingError(ApprovalNotExecutableError):
    code = "APPROVAL_BINDING_MISMATCH"
    message = "The resubmitted call does not match the approved request."


class ApprovalExpiredError(ApprovalNotExecutableError):
    code = "APPROVAL_EXPIRED"
    message = "This approval has expired and cannot be used."


class ApprovalReplayedError(ApprovalNotExecutableError):
    code = "APPROVAL_ALREADY_EXECUTED"
    message = "This approval has already been used."


class PolicyDeniedError(AgentShieldError):
    code = "POLICY_DENIED"
    status_code = 200  # Gateway returns 200 with decision body, not HTTP error
    message = "Tool call denied by security policy."


# ---------------------------------------------------------------
# Validation errors
# ---------------------------------------------------------------
class SchemaValidationError(AgentShieldError):
    code = "SCHEMA_VALIDATION_FAILED"
    status_code = 422
    message = "The tool call arguments do not match the registered tool schema."


# ---------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------
class RateLimitError(AgentShieldError):
    code = "RATE_LIMIT_EXCEEDED"
    status_code = 429
    message = "Too many requests. Please slow down."


class ConcurrencyLimitError(AgentShieldError):
    code = "CONCURRENCY_LIMIT_EXCEEDED"
    status_code = 429
    message = "Too many concurrent executions for this agent or tenant. Retry shortly."
