"""Request/response schemas for the GitHub integration admin API.

Response models expose only non-secret metadata. Credential material (the App
private key, installation tokens, ``credential_ref``) is never serialized here, so
a token cannot leak through an API response (PART B/F/K).
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel


class GithubConnectOut(BaseModel):
    """State-validated GitHub App installation entry point."""

    install_url: str
    state: str
    expires_in: int


class GithubInstallationOut(BaseModel):
    id: uuid.UUID
    installation_id: int
    account_login: str
    account_type: str
    repository_selection: str
    status: str
    permissions: dict[str, Any]
    app_id: str | None = None
    repository_count: int = 0
    created_at: datetime
    updated_at: datetime


class GithubRepositoryOut(BaseModel):
    id: uuid.UUID
    github_repo_id: int
    full_name: str
    owner: str
    name: str
    private: bool
    default_branch: str | None = None
    is_active: bool


class GithubSyncOut(BaseModel):
    installation_id: int
    discovered: int
    added: int
    deactivated: int
    total_active: int


class GithubStatusOut(BaseModel):
    """Safe integration status for the frontend (no secrets)."""

    configured: bool
    app_slug: str | None = None
    callback_configured: bool
    webhook_secret_configured: bool
