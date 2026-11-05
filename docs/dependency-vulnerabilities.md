# Dependency vulnerability position

Scope: the Python backend dependency set that AgentShield ships. Frontend
packages are tracked separately in `docs/frontend-console.md`.

Method: `pip-audit` 2.10.1 against the OSV database, run from inside the backend
container, plus `uv export --frozen --no-dev` so the audit covers exactly the set
the production image installs.

```bash
cd backend
uv export --frozen --no-dev --no-emit-project -q -o /tmp/requirements-prod.txt
pip-audit -r /tmp/requirements-prod.txt --no-deps --strict
```

The same commands run in CI as the `Backend — Dependency Vulnerability Audit` job
of `.github/workflows/ci.yml`.

## Findings before remediation

Baseline environment: `fastapi 0.115.5`, `starlette 0.41.3`, `anyio 4.7.0`,
`python-multipart 0.0.17`, `python-jose 3.3.0`, `uv 0.5.4`, image `pip 25.0.1`.

| Package | Version | Advisories | Fixed by | Action |
| --- | --- | --- | --- | --- |
| starlette | 0.41.3 | PYSEC-2026-161, PYSEC-2026-248, PYSEC-2026-249, PYSEC-2026-1941, PYSEC-2026-1942, PYSEC-2026-2280, PYSEC-2026-2281 | 0.47.2, 0.49.1, 1.0.1, 1.1.0, 1.3.0, **1.3.1** | Upgraded and pinned |
| fastapi | 0.115.5 | (carrier: pulls the vulnerable starlette) | **0.162.0** | Upgraded; starlette now declared directly |
| anyio | 4.7.0 | PYSEC-2026-4024, PYSEC-2026-4025 | **4.14.2** | Dev floor raised to `anyio>=4.14.2`; resolves to 4.16.0 |
| python-multipart | 0.0.17 | PYSEC-2026-1851, PYSEC-2026-1852, PYSEC-2026-3036..3040 | **0.0.31** | `pyproject.toml` already declared 0.0.31; `uv.lock` was stale at 0.0.17 and is now regenerated |
| python-jose | 3.3.0 | PYSEC-2024-232, PYSEC-2024-233, PYSEC-2025-185, PYSEC-2026-4298 | 3.4.0 | **Removed** — unused (see below) |
| ecdsa | 0.19.2 | PYSEC-2026-1325 | **no fixed release** | Removed with its only importer, python-jose |
| uv (build tool) | 0.5.4 | PYSEC-2026-2001, PYSEC-2026-2295, PYSEC-2026-4321, CVE-2026-114110, GHSA-4gg8-gxpx-9rph, GHSA-w476-p2h3-79g9 | **0.13.4+** | Dockerfile pins `uv==0.13.7` |
| pip (base image) | 25.0.1 | PYSEC-2026-196, PYSEC-2026-1795, PYSEC-2026-1796, PYSEC-2026-2875, PYSEC-2026-2876, PYSEC-2026-3721 | **26.2.0** | Dockerfile upgrades pip in the same layer |
| pytest (dev only) | 8.3.3 | PYSEC-2026-1845 | 9.0.3 | **Open, deliberately** — see "Not remediated" |

## What changed and why

1. **`starlette==1.3.1` is a direct dependency.** FastAPI's own requirement is
   `starlette>=0.46.0` with no upper bound, so leaving starlette transitive means
   any FastAPI release can move the web framework underneath the gateway. Pinning
   it directly makes the advisory floor explicit and reviewable.
2. **`fastapi==0.162.0`.** Verified against this application, not adopted blindly:
   the full backend suite (206 tests) passes on FastAPI 0.162.0 + Starlette 1.3.1 +
   Pydantic 2.10.1, `mypy app` is clean, and `ruff check`/`ruff format --check` are
   clean. Pydantic stays at 2.10.1 — the upgrade did not require a validation-model
   change, and changing it would widen the blast radius for no security gain.
3. **`python-jose[cryptography]` removed.** Nothing under `app/` or `tests/` ever
   imported it. Sessions are opaque Redis tokens with an HttpOnly cookie and a CSRF
   digest, and agent auth is an argon2-hashed API key — there is no JWT anywhere in
   the design. Keeping an unused JOSE stack, whose transitive `ecdsa` has **no fixed
   release**, would leave an unpatchable advisory in the shipped image.
4. **The image installs the lock, not a re-resolution.** `backend/Dockerfile` now
   copies `uv.lock` and installs `uv export --frozen --no-dev --no-emit-project`, so
   the container contains exactly the set CI and the test suite validated.
   `backend/.dockerignore` also excludes `.venv_old/` (a 317 MB stale tree that was
   being sent into the build context).

## Regression guard

`backend/tests/security/test_dependency_floor.py` fails the suite if a manifest or
an installed environment drops below the advisory-free releases, or if
`jose`/`ecdsa` becomes importable again. It was checked in both directions: 8 passed
against the patched environment, and it failed with 5 findings against the old one
(`starlette 0.41.3`, `fastapi 0.115.5`, `python-multipart 0.0.17`, `anyio 4.7.0`,
`jose` present).

## Not remediated, with reasons

- **`pytest 8.3.3` → 9.0.3 (PYSEC-2026-1845).** Test-only, never shipped, and the
  upgrade is not a one-line pin: pytest 9 needs a pytest-asyncio major bump too,
  which re-touches every async fixture in the suite. Tracked as dev-tooling work.
  This is why the CI audit gate covers the `--no-dev` export rather than the whole
  dev environment — otherwise the gate would be red for a non-shipping package and
  people would start ignoring it.
- **`agentshield-backend` itself** cannot be audited (not published to PyPI); it is
  the application under review, covered by the security tests instead.

## Framework behaviour checked after the major bump

Starlette 0.41 → 1.3 is a major version change, so these were verified rather than
assumed:

- no `Form(...)` endpoint exists in `app/`, so Starlette's stricter
  `Content-Type` handling for form parsing cannot affect the login or CSRF paths;
- the session cookie flags asserted end-to-end in
  `tests/integration/test_auth_security.py` still hold;
- request body limiting (`tests/unit/test_body_limit.py`) and
  `X-Forwarded-For` handling (`tests/security/test_gateway_flow.py`) still hold;
- the audit CSV export still streams through `StreamingResponse` with the redaction
  and formula-escaping behaviour in `tests/security/test_audit_export_redaction.py`;
- the gateway and MCP paths fail closed on a live container, verified by booting the
  rebuilt image against the isolated test database.
