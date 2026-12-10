"""Structured, secret-free errors for the GitHub integration.

Client-facing messages are deliberately generic: they never contain tokens, the
App private key, or sensitive repository details. Investigation detail (operation,
installation id, repository identity) is recorded in audit metadata instead, which
PART J requires and which is not an error message.

Adapter-raised errors are caught by the execution engine and recorded as a FAILED
execution; the adapter appends a specific security event before raising so the
reason is still observable without leaking it to the caller.
"""

from __future__ import annotations

from app.core.errors import AgentShieldError


class GithubIntegrationError(AgentShieldError):
    code = "GITHUB_ERROR"
    status_code = 502
    message = "The GitHub operation could not be completed."


class GithubNotConfiguredError(GithubIntegrationError):
    code = "GITHUB_NOT_CONFIGURED"
    status_code = 503
    message = "The GitHub integration is not configured."


class GithubInstallationNotFoundError(GithubIntegrationError):
    code = "GITHUB_INSTALLATION_NOT_FOUND"
    status_code = 404
    message = "The GitHub installation was not found."


class GithubAccessDeniedError(GithubIntegrationError):
    code = "GITHUB_ACCESS_DENIED"
    status_code = 403
    message = "This GitHub installation is not accessible to the requesting tenant."


class GithubRepositoryNotAuthorizedError(GithubIntegrationError):
    code = "GITHUB_REPOSITORY_NOT_AUTHORIZED"
    status_code = 403
    message = "The requested repository is not authorized for this installation."


class GithubInstallationInactiveError(GithubIntegrationError):
    code = "GITHUB_INSTALLATION_INACTIVE"
    status_code = 403
    message = "This GitHub installation is not active."


class GithubCredentialError(GithubIntegrationError):
    code = "GITHUB_CREDENTIAL_UNAVAILABLE"
    status_code = 503
    message = "GitHub credentials are unavailable; the operation was denied."


class GithubApiError(GithubIntegrationError):
    code = "GITHUB_API_ERROR"
    status_code = 502
    message = "The GitHub API returned an error."


class GithubRateLimitedError(GithubIntegrationError):
    code = "GITHUB_RATE_LIMITED"
    status_code = 429
    message = "GitHub API rate limit reached. Retry later."


class GithubWebhookVerificationError(GithubIntegrationError):
    code = "GITHUB_WEBHOOK_VERIFICATION_FAILED"
    status_code = 401
    message = "Webhook signature verification failed."


class GithubWebhookUnavailableError(GithubIntegrationError):
    code = "GITHUB_WEBHOOK_UNAVAILABLE"
    status_code = 503
    message = "Webhook processing is temporarily unavailable."


# ---------------------------------------------------------------
# Installation ownership verification (STEP 7.2)
#
# Every one of these fails CLOSED: a rejected verification never binds an
# installation and never mints a token. Messages are generic and secret-free;
# the authorization code, user access token, and callback query string are never
# logged or returned.
# ---------------------------------------------------------------
class GithubOAuthExchangeError(GithubIntegrationError):
    code = "GITHUB_OAUTH_EXCHANGE_FAILED"
    status_code = 403
    message = "GitHub user authorization could not be completed."


class GithubIdentityVerificationError(GithubIntegrationError):
    code = "GITHUB_IDENTITY_VERIFICATION_FAILED"
    status_code = 403
    message = "The GitHub user identity could not be verified."


class GithubInstallationAccessError(GithubIntegrationError):
    code = "GITHUB_INSTALLATION_ACCESS_DENIED"
    status_code = 403
    message = "The GitHub installation is not accessible to the authenticated user."


class GithubOwnershipVerificationError(GithubIntegrationError):
    code = "GITHUB_OWNERSHIP_VERIFICATION_FAILED"
    status_code = 403
    message = "Ownership of the GitHub installation account could not be verified."


class GithubOrganizationAuthorityError(GithubIntegrationError):
    code = "GITHUB_ORGANIZATION_AUTHORITY_REQUIRED"
    status_code = 403
    message = (
        "Active organization administrator authority is required to connect this installation."
    )


class GithubInstallationUnverifiedError(GithubIntegrationError):
    code = "GITHUB_INSTALLATION_UNVERIFIED"
    status_code = 403
    message = "This GitHub installation has not completed ownership verification."
