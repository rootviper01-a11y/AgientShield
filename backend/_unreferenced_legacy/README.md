# Unreferenced legacy modules (not shipped, not imported)

These 19 modules sat under `app/` but were unreachable from `app.main`:

- no router mounted `api/audit.py`, `api/tools.py` or `api/approvals.py` —
  `app/api/router.py` mounts `agents`, `console`, `policies`, `users`, `roles` and
  `registry`, and the console/registry routers already expose the audit-log,
  approval and tool-registry endpoints these files re-implement;
- `services/gateway.py` (the pre-runtime policy gateway, superseded by
  `app/gateway/router.py` plus `app/policies/{evaluator,service,escalation}.py`);
- the `policies/engine.py`, `repositories/*`, `schemas/*` and `services/*` files
  that only the above imported, so the whole cluster was reachable only from itself.

Evidence, not assertion:

1. every one of them reported **0% statement coverage** across the full backend
   suite (985 statements, ~24% of the whole `app/` measurement);
2. a repo-wide grep over `backend/app`, `backend/tests`, `scripts/`, `docker/` and
   `frontend/app` found no import of any of them outside this cluster;
3. after moving them, `python -c "import app.main"`, `mypy app`, `ruff check` and
   the entire test suite still pass — the import graph never touched them.

They are kept here rather than deleted so the removal is reviewable and trivially
reversible (move the file back to its old path). Nothing in this directory is part
of the wheel, the Docker image build, or the coverage measurement
(`[tool.coverage.run] source = ["app"]`).

Recommended follow-up: delete this directory once the security review confirms no
deployment calls these endpoints directly (they were never exposed, so it should
not), or restore a file if a future feature genuinely needs its behaviour — in
which case it must be re-tested and mounted, not revived silently.
