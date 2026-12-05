"""GitHub tool catalog, risk tiers, and argument-schema hardening (PART C/E/H).

Pure unit tests over the declarative catalog. They prove the risk classification
is consistent (reads LOW, writes MEDIUM/HIGH, destructive HIGH), every schema is a
valid Draft 7 object that forbids extra properties, and identifier/path constraints
reject smuggling and traversal before any adapter or GitHub call is reached.
"""

from __future__ import annotations

from jsonschema import Draft7Validator

from app.integrations.github.tools import GITHUB_TOOLS, tool_spec

_DESTRUCTIVE = {"github.merge_pull_request", "github.delete_file", "github.delete_branch"}
_READ_METHODS = {"GET", "HEAD", "OPTIONS"}


def _validator(name: str) -> Draft7Validator:
    return Draft7Validator(GITHUB_TOOLS[name].schema)


def test_catalog_is_complete_and_namespaced() -> None:
    assert len(GITHUB_TOOLS) == 28
    assert all(name.startswith("github.") for name in GITHUB_TOOLS)
    assert tool_spec("github.get_repository") is not None
    assert tool_spec("github.does_not_exist") is None


def test_every_schema_is_valid_draft7_and_forbids_extras() -> None:
    for name, spec in GITHUB_TOOLS.items():
        Draft7Validator.check_schema(spec.schema)
        assert spec.schema["additionalProperties"] is False, name
        assert spec.schema["type"] == "object", name


def test_risk_tiers_match_operation_class() -> None:
    for name, spec in GITHUB_TOOLS.items():
        if spec.method in _READ_METHODS and spec.kind != "create_branch":
            assert spec.tier == "LOW", name
        else:
            assert spec.tier in {"MEDIUM", "HIGH"}, name
        if name in _DESTRUCTIVE:
            assert spec.tier == "HIGH", name


def test_repo_scoped_tools_require_binding_triple() -> None:
    for name, spec in GITHUB_TOOLS.items():
        if spec.needs_repo:
            required = spec.schema["required"]
            assert {"installation_id", "owner", "repo"} <= set(required), name


def test_get_repository_accepts_minimal_valid_arguments() -> None:
    validator = _validator("github.get_repository")
    assert validator.is_valid({"installation_id": 1, "owner": "acme", "repo": "widgets"})


def test_extra_properties_are_rejected() -> None:
    validator = _validator("github.get_repository")
    assert not validator.is_valid(
        {"installation_id": 1, "owner": "acme", "repo": "widgets", "decision": "ALLOW"}
    )
    assert not validator.is_valid(
        {"installation_id": 1, "owner": "acme", "repo": "widgets", "authorized": True}
    )


def test_missing_required_binding_is_rejected() -> None:
    validator = _validator("github.get_repository")
    assert not validator.is_valid({"installation_id": 1, "owner": "acme"})
    assert not validator.is_valid({"owner": "acme", "repo": "widgets"})


def test_installation_id_must_be_positive_integer() -> None:
    validator = _validator("github.get_repository")
    assert not validator.is_valid({"installation_id": 0, "owner": "acme", "repo": "widgets"})
    assert not validator.is_valid({"installation_id": -1, "owner": "acme", "repo": "widgets"})
    assert not validator.is_valid({"installation_id": "1", "owner": "acme", "repo": "widgets"})


def test_owner_and_repo_reject_path_segments() -> None:
    validator = _validator("github.get_repository")
    for bad in ("evil/org", "../etc", "a b", "acme;rm", "acme/.."):
        assert not validator.is_valid({"installation_id": 1, "owner": bad, "repo": "widgets"}), bad
    assert not validator.is_valid({"installation_id": 1, "owner": "acme", "repo": "../secret"})


def test_file_path_rejects_traversal_but_allows_normal_paths() -> None:
    validator = _validator("github.get_content")
    base = {"installation_id": 1, "owner": "acme", "repo": "widgets"}
    assert not validator.is_valid({**base, "path": "../../etc/passwd"})
    assert not validator.is_valid({**base, "path": "src/../../secret"})
    assert validator.is_valid({**base, "path": "src/main.py"})
    assert validator.is_valid({**base, "path": "README.md"})


def test_write_tools_require_their_payload_fields() -> None:
    issue = _validator("github.create_issue")
    base = {"installation_id": 1, "owner": "acme", "repo": "widgets"}
    assert issue.is_valid({**base, "title": "Bug"})
    assert not issue.is_valid(base)  # title required
    merge = _validator("github.merge_pull_request")
    assert merge.is_valid({**base, "pull_number": 7})
    assert not merge.is_valid({**base, "pull_number": 0})
    assert not merge.is_valid({**base, "pull_number": 7, "merge_method": "evil"})


def test_list_repositories_is_installation_scoped_only() -> None:
    spec = GITHUB_TOOLS["github.list_repositories"]
    assert spec.needs_repo is False
    assert spec.schema["required"] == ["installation_id"]
    assert _validator("github.list_repositories").is_valid({"installation_id": 1})
