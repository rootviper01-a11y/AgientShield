"""Declarative catalog of GitHub tools exposed through the gateway.

Each entry maps one AgentShield tool name to a GitHub REST operation, a Draft 7
argument schema, and a default risk tier (PART C/E). The tier drives the seeded
policy effect: LOW -> ALLOW, MEDIUM/HIGH -> PENDING_APPROVAL. Operators can retune
any tier through the existing policy architecture; nothing here is hardwired into
the gateway.

Every repo-scoped tool requires ``installation_id`` + ``owner`` + ``repo``. The
adapter authorizes that triple against the tenant-bound installation and the
discovered repository allowlist before any GitHub call. Schemas forbid extra
properties and constrain identifiers so arguments cannot smuggle path segments.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

__all__ = ["GITHUB_TOOLS", "GithubToolSpec", "tool_spec"]

_LOGIN = {"type": "string", "minLength": 1, "maxLength": 200, "pattern": r"^[A-Za-z0-9_.-]+$"}
# Refs and branches are interpolated into REST paths; reject ``..`` so httpx URL
# normalization cannot walk the request out of the authorized owner/repo subtree.
_BRANCH = {
    "type": "string",
    "minLength": 1,
    "maxLength": 255,
    "pattern": r"^(?!.*\.\.)[A-Za-z0-9_./-]+$",
}
_REF = {
    "type": "string",
    "minLength": 1,
    "maxLength": 255,
    "pattern": r"^(?!.*\.\.)[A-Za-z0-9_./-]+$",
}
_FILE_PATH = {
    "type": "string",
    "minLength": 1,
    "maxLength": 1000,
    "pattern": r"^(?!.*\.\.)[A-Za-z0-9_./ -]+$",
}
_SHA = {"type": "string", "minLength": 1, "maxLength": 64, "pattern": r"^[A-Za-z0-9]+$"}
_NUMBER = {"type": "integer", "minimum": 1}
_TITLE = {"type": "string", "minLength": 1, "maxLength": 256}
_BODY = {"type": "string", "maxLength": 65536}
_MESSAGE = {"type": "string", "minLength": 1, "maxLength": 1000}
_CONTENT_B64 = {"type": "string", "minLength": 1, "maxLength": 1_400_000}
_STATE = {"type": "string", "enum": ["open", "closed", "all"]}
_LABELS = {
    "type": "array",
    "items": {"type": "string", "minLength": 1, "maxLength": 100},
    "maxItems": 50,
}
_LOGINS = {
    "type": "array",
    "items": {"type": "string", "minLength": 1, "maxLength": 200},
    "maxItems": 50,
}
_PER_PAGE = {"type": "integer", "minimum": 1, "maximum": 100}
_INSTALLATION_ID = {"type": "integer", "minimum": 1}


@dataclass(frozen=True, slots=True)
class GithubToolSpec:
    name: str
    description: str
    tier: str
    schema: dict[str, Any]
    method: str = "GET"
    path: str = ""
    query: tuple[str, ...] = ()
    body: tuple[str, ...] = ()
    paginate: bool = False
    kind: str = "standard"
    needs_repo: bool = True
    extra: dict[str, Any] = field(default_factory=dict)


def _schema(props: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": props,
        "required": required,
    }


def _repo_props(**extra: Any) -> dict[str, Any]:
    props: dict[str, Any] = {
        "installation_id": _INSTALLATION_ID,
        "owner": _LOGIN,
        "repo": _LOGIN,
    }
    props.update(extra)
    return props


def _repo_schema(required_extra: list[str], **extra: Any) -> dict[str, Any]:
    return _schema(_repo_props(**extra), ["installation_id", "owner", "repo", *required_extra])


_TOOLS: tuple[GithubToolSpec, ...] = (
    # ---------------- TASK 1: repository operations (read, LOW) ----------------
    GithubToolSpec(
        name="github.list_repositories",
        description="List repositories discovered for a GitHub installation (tenant-scoped).",
        tier="LOW",
        schema=_schema({"installation_id": _INSTALLATION_ID}, ["installation_id"]),
        kind="list_repositories",
        needs_repo=False,
    ),
    GithubToolSpec(
        name="github.get_repository",
        description="Read repository metadata.",
        tier="LOW",
        schema=_repo_schema([]),
        path="/repos/{owner}/{repo}",
    ),
    GithubToolSpec(
        name="github.list_branches",
        description="List repository branches.",
        tier="LOW",
        schema=_repo_schema([], per_page=_PER_PAGE),
        path="/repos/{owner}/{repo}/branches",
        query=("per_page",),
        paginate=True,
    ),
    GithubToolSpec(
        name="github.get_branch",
        description="Read branch details.",
        tier="LOW",
        schema=_repo_schema(["branch"], branch=_BRANCH),
        path="/repos/{owner}/{repo}/branches/{branch}",
    ),
    GithubToolSpec(
        name="github.list_commits",
        description="List repository commits.",
        tier="LOW",
        schema=_repo_schema([], sha=_REF, path=_FILE_PATH, per_page=_PER_PAGE),
        path="/repos/{owner}/{repo}/commits",
        query=("sha", "path", "per_page"),
        paginate=True,
    ),
    GithubToolSpec(
        name="github.get_commit",
        description="Read commit details.",
        tier="LOW",
        schema=_repo_schema(["ref"], ref=_REF),
        path="/repos/{owner}/{repo}/commits/{ref}",
    ),
    GithubToolSpec(
        name="github.get_content",
        description="Read a file or directory's contents.",
        tier="LOW",
        schema=_repo_schema(["path"], path=_FILE_PATH, ref=_REF),
        path="/repos/{owner}/{repo}/contents/{path}",
        query=("ref",),
        kind="content",
    ),
    GithubToolSpec(
        name="github.search_code",
        description="Search code within an authorized repository.",
        tier="LOW",
        schema=_repo_schema(
            ["query"],
            query={"type": "string", "minLength": 1, "maxLength": 256},
            per_page=_PER_PAGE,
        ),
        path="/search/code",
        kind="search_code",
    ),
    # ---------------- TASK 2: pull request operations ----------------
    GithubToolSpec(
        name="github.list_pull_requests",
        description="List pull requests.",
        tier="LOW",
        schema=_repo_schema([], state=_STATE, per_page=_PER_PAGE),
        path="/repos/{owner}/{repo}/pulls",
        query=("state", "per_page"),
        paginate=True,
    ),
    GithubToolSpec(
        name="github.get_pull_request",
        description="Read a pull request.",
        tier="LOW",
        schema=_repo_schema(["pull_number"], pull_number=_NUMBER),
        path="/repos/{owner}/{repo}/pulls/{pull_number}",
    ),
    GithubToolSpec(
        name="github.list_pull_request_files",
        description="List files changed in a pull request.",
        tier="LOW",
        schema=_repo_schema(["pull_number"], pull_number=_NUMBER, per_page=_PER_PAGE),
        path="/repos/{owner}/{repo}/pulls/{pull_number}/files",
        query=("per_page",),
        paginate=True,
    ),
    GithubToolSpec(
        name="github.list_pull_request_reviews",
        description="List reviews on a pull request.",
        tier="LOW",
        schema=_repo_schema(["pull_number"], pull_number=_NUMBER, per_page=_PER_PAGE),
        path="/repos/{owner}/{repo}/pulls/{pull_number}/reviews",
        query=("per_page",),
        paginate=True,
    ),
    GithubToolSpec(
        name="github.get_pull_request_status",
        description="Read combined commit status for a pull request head ref.",
        tier="LOW",
        schema=_repo_schema(["ref"], ref=_REF),
        path="/repos/{owner}/{repo}/commits/{ref}/status",
    ),
    GithubToolSpec(
        name="github.create_pull_request",
        description="Open a pull request (write; approval required).",
        tier="MEDIUM",
        schema=_repo_schema(
            ["title", "head", "base"],
            title=_TITLE,
            head=_BRANCH,
            base=_BRANCH,
            body=_BODY,
            draft={"type": "boolean"},
        ),
        method="POST",
        path="/repos/{owner}/{repo}/pulls",
        body=("title", "head", "base", "body", "draft"),
    ),
    GithubToolSpec(
        name="github.create_pull_request_comment",
        description="Comment on a pull request (write; approval required).",
        tier="MEDIUM",
        schema=_repo_schema(["pull_number", "body"], pull_number=_NUMBER, body=_BODY),
        method="POST",
        path="/repos/{owner}/{repo}/issues/{pull_number}/comments",
        body=("body",),
    ),
    GithubToolSpec(
        name="github.request_pull_request_review",
        description="Request reviewers on a pull request (write; approval required).",
        tier="MEDIUM",
        schema=_repo_schema(["pull_number", "reviewers"], pull_number=_NUMBER, reviewers=_LOGINS),
        method="POST",
        path="/repos/{owner}/{repo}/pulls/{pull_number}/requested_reviewers",
        body=("reviewers",),
    ),
    GithubToolSpec(
        name="github.merge_pull_request",
        description="Merge a pull request (destructive; approval required).",
        tier="HIGH",
        schema=_repo_schema(
            ["pull_number"],
            pull_number=_NUMBER,
            merge_method={"type": "string", "enum": ["merge", "squash", "rebase"]},
            commit_title=_TITLE,
        ),
        method="PUT",
        path="/repos/{owner}/{repo}/pulls/{pull_number}/merge",
        body=("merge_method", "commit_title"),
    ),
    # ---------------- TASK 3: issue operations ----------------
    GithubToolSpec(
        name="github.list_issues",
        description="List issues.",
        tier="LOW",
        schema=_repo_schema([], state=_STATE, per_page=_PER_PAGE),
        path="/repos/{owner}/{repo}/issues",
        query=("state", "per_page"),
        paginate=True,
    ),
    GithubToolSpec(
        name="github.get_issue",
        description="Read an issue.",
        tier="LOW",
        schema=_repo_schema(["issue_number"], issue_number=_NUMBER),
        path="/repos/{owner}/{repo}/issues/{issue_number}",
    ),
    GithubToolSpec(
        name="github.create_issue",
        description="Create an issue (write; approval required).",
        tier="MEDIUM",
        schema=_repo_schema(["title"], title=_TITLE, body=_BODY, labels=_LABELS, assignees=_LOGINS),
        method="POST",
        path="/repos/{owner}/{repo}/issues",
        body=("title", "body", "labels", "assignees"),
    ),
    GithubToolSpec(
        name="github.create_issue_comment",
        description="Comment on an issue (write; approval required).",
        tier="MEDIUM",
        schema=_repo_schema(["issue_number", "body"], issue_number=_NUMBER, body=_BODY),
        method="POST",
        path="/repos/{owner}/{repo}/issues/{issue_number}/comments",
        body=("body",),
    ),
    GithubToolSpec(
        name="github.update_issue",
        description="Update issue metadata/state (write; approval required).",
        tier="MEDIUM",
        schema=_repo_schema(
            ["issue_number"],
            issue_number=_NUMBER,
            state={"type": "string", "enum": ["open", "closed"]},
            title=_TITLE,
            body=_BODY,
            labels=_LABELS,
            assignees=_LOGINS,
        ),
        method="PATCH",
        path="/repos/{owner}/{repo}/issues/{issue_number}",
        body=("state", "title", "body", "labels", "assignees"),
    ),
    GithubToolSpec(
        name="github.add_issue_labels",
        description="Add labels to an issue (write; approval required).",
        tier="MEDIUM",
        schema=_repo_schema(["issue_number", "labels"], issue_number=_NUMBER, labels=_LABELS),
        method="POST",
        path="/repos/{owner}/{repo}/issues/{issue_number}/labels",
        body=("labels",),
    ),
    # ---------------- TASK 4: branch and file operations ----------------
    GithubToolSpec(
        name="github.create_branch",
        description="Create a branch from a ref (write; approval required).",
        tier="MEDIUM",
        schema=_repo_schema(["branch"], branch=_BRANCH, from_ref=_REF),
        method="POST",
        path="/repos/{owner}/{repo}/git/refs",
        kind="create_branch",
    ),
    GithubToolSpec(
        name="github.create_file",
        description="Create a file (write; approval required).",
        tier="MEDIUM",
        schema=_repo_schema(
            ["path", "content", "message"],
            path=_FILE_PATH,
            content=_CONTENT_B64,
            message=_MESSAGE,
            branch=_BRANCH,
        ),
        method="PUT",
        path="/repos/{owner}/{repo}/contents/{path}",
        body=("message", "content", "branch"),
    ),
    GithubToolSpec(
        name="github.update_file",
        description="Update a file (write; approval required).",
        tier="MEDIUM",
        schema=_repo_schema(
            ["path", "content", "message", "sha"],
            path=_FILE_PATH,
            content=_CONTENT_B64,
            message=_MESSAGE,
            sha=_SHA,
            branch=_BRANCH,
        ),
        method="PUT",
        path="/repos/{owner}/{repo}/contents/{path}",
        body=("message", "content", "sha", "branch"),
    ),
    GithubToolSpec(
        name="github.delete_file",
        description="Delete a file (destructive; approval required).",
        tier="HIGH",
        schema=_repo_schema(
            ["path", "message", "sha"],
            path=_FILE_PATH,
            message=_MESSAGE,
            sha=_SHA,
            branch=_BRANCH,
        ),
        method="DELETE",
        path="/repos/{owner}/{repo}/contents/{path}",
        body=("message", "sha", "branch"),
    ),
    GithubToolSpec(
        name="github.delete_branch",
        description="Delete a branch (destructive; approval required).",
        tier="HIGH",
        schema=_repo_schema(["branch"], branch=_BRANCH),
        method="DELETE",
        path="/repos/{owner}/{repo}/git/refs/heads/{branch}",
    ),
)

GITHUB_TOOLS: dict[str, GithubToolSpec] = {spec.name: spec for spec in _TOOLS}


def tool_spec(name: str) -> GithubToolSpec | None:
    return GITHUB_TOOLS.get(name)
