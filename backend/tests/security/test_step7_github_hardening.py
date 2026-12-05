"""STEP 7 regressions for GitHub integration hardening.

Covers the confirmed findings:
- ref/branch path traversal that could escape the authorized owner/repo subtree
  once httpx normalizes dot segments (repo-allowlist bypass);
- search_code qualifier injection that broadens scope beyond the bound repo;
- a non-ASCII webhook signature raising TypeError (unhandled 500) instead of a
  clean verification failure;
- suspend/unsuspend webhooks applied to a REVOKED installation violating the
  revoked-state check constraint (IntegrityError/500).

All GitHub network access is stubbed; no real repository is touched.
"""

from __future__ import annotations

import hashlib
import hmac
from types import SimpleNamespace
from typing import Any, cast

import pytest
from jsonschema import Draft7Validator
from sqlalchemy.ext.asyncio import AsyncSession

from app.integrations.github.adapters import _execute_spec
from app.integrations.github.tools import GITHUB_TOOLS, tool_spec
from app.integrations.github.webhooks import _apply_installation_event, verify_signature
from app.models.github import GithubInstallation, GithubInstallationStatus

pytestmark = pytest.mark.asyncio

_BASE = {"installation_id": 1, "owner": "acme", "repo": "widgets"}
_TRAVERSALS = (
    "..",
    "../../secret",
    "main/../../../other-repo/contents/.env",
    "refs/heads/../../../../repos/o/r2/git/refs/heads/main",
    "a/../b",
)


def _validator(name: str) -> Draft7Validator:
    return Draft7Validator(GITHUB_TOOLS[name].schema)


@pytest.mark.parametrize(
    ("tool", "field", "extra"),
    [
        ("github.get_commit", "ref", {}),
        ("github.get_pull_request_status", "ref", {}),
        ("github.get_content", "ref", {"path": "README.md"}),
        ("github.list_commits", "sha", {}),
        ("github.get_branch", "branch", {}),
        ("github.delete_branch", "branch", {}),
        ("github.create_branch", "from_ref", {"branch": "main"}),
        ("github.create_branch", "branch", {}),
    ],
)
async def test_ref_and_branch_reject_dot_segment_traversal(
    tool: str, field: str, extra: dict[str, Any]
) -> None:
    validator = _validator(tool)
    for bad in _TRAVERSALS:
        assert not validator.is_valid({**_BASE, **extra, field: bad}), (tool, field, bad)


@pytest.mark.parametrize(
    ("tool", "field", "good", "extra"),
    [
        ("github.get_commit", "ref", "main", {}),
        ("github.get_commit", "ref", "a" * 40, {}),
        ("github.get_commit", "ref", "v1.0.0", {}),
        ("github.get_branch", "branch", "feature/login", {}),
        ("github.delete_branch", "branch", "release/1.2", {}),
        ("github.create_branch", "from_ref", "main", {"branch": "main"}),
    ],
)
async def test_legitimate_refs_and_branches_still_validate(
    tool: str, field: str, good: str, extra: dict[str, Any]
) -> None:
    assert _validator(tool).is_valid({**_BASE, **extra, field: good}), (tool, field, good)


class _RecordingClient:
    """Stub GitHub client that captures the params of the single request made."""

    def __init__(self) -> None:
        self.params: dict[str, Any] | None = None
        self.calls = 0

    async def request(
        self,
        method: str,
        path: str,
        *,
        token: str,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        self.calls += 1
        self.params = params
        return {"items": []}


async def test_search_code_strips_scope_broadening_qualifiers() -> None:
    spec = tool_spec("github.search_code")
    assert spec is not None
    client = _RecordingClient()
    arguments = {
        **_BASE,
        "query": "password repo:evil/other org:badcorp user:victim",
    }
    await _execute_spec(spec, arguments, client, "token")  # type: ignore[arg-type]
    assert client.calls == 1
    assert client.params is not None
    # Only the authoritative repo binding survives; caller qualifiers are removed.
    assert client.params["q"] == "password repo:acme/widgets"


async def test_search_code_plain_query_is_unchanged() -> None:
    spec = tool_spec("github.search_code")
    assert spec is not None
    client = _RecordingClient()
    args = {**_BASE, "query": "TODO fixme"}
    await _execute_spec(spec, args, client, "token")  # type: ignore[arg-type]
    assert client.params is not None
    assert client.params["q"] == "TODO fixme repo:acme/widgets"


async def test_non_ascii_webhook_signature_fails_closed_without_raising() -> None:
    secret = "webhook-secret"
    payload = b'{"action":"ping"}'
    # A header that is not pure ASCII previously made compare_digest raise TypeError.
    assert verify_signature(secret, payload, "sha256=" + "é" * 64) is False
    assert verify_signature(secret, payload, "sha256=" + "zz" * 32) is False
    assert verify_signature(secret, payload, None) is False
    assert verify_signature(secret, payload, "md5=abc") is False


async def test_valid_webhook_signature_still_verifies() -> None:
    secret = "webhook-secret"
    payload = b'{"action":"ping"}'
    digest = hmac.new(secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()
    assert verify_signature(secret, payload, f"sha256={digest}") is True


@pytest.mark.parametrize("action", ["suspend", "unsuspend"])
async def test_revoked_installation_ignores_suspend_and_unsuspend(action: str) -> None:
    installation = SimpleNamespace(
        status=GithubInstallationStatus.REVOKED,
        suspended_at=None,
        revoked_at=object(),
        installation_id=1,
    )
    # A revoked (deleted) installation must not transition; doing so would leave
    # revoked_at set and violate ck_github_installations_revoked_state.
    effect = await _apply_installation_event(
        cast(AsyncSession, None), cast(GithubInstallation, installation), action, {}
    )
    assert effect == "ignored"
    assert installation.status == GithubInstallationStatus.REVOKED
