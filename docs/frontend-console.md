# AgentShield operations console

The Next.js App Router frontend is a responsive security operations console.
Dashboard routes require a valid server-side session before the page renders.
The browser gets effective permissions from the authenticated API and uses
them only to hide unavailable controls. The backend remains authoritative for
every read and mutation.

## Screens and data

| Screen | Route | Backend source |
| --- | --- | --- |
| Overview | `/overview` | Counts from the live agents, tools, policies, approvals, authorization-event and threat-signal APIs |
| Registered agents | `/agents` | `/api/v1/agents` |
| Tools | `/tools` | `/api/v1/tools` |
| Security policies | `/policies` | `/api/v1/policies` |
| Authorization events | `/authorization-events` | `/api/v1/authorization-events` |
| Approval queue | `/approvals` | `/api/v1/approvals` and review endpoints |
| Threat signals | `/threat-signals` | `/api/v1/threat-signals` |
| Audit logs | `/audit-log` | `/api/v1/audit-log` |
| Settings | `/settings` | `/auth/me`, `/api/v1/me/permissions`, `/auth/change-password` |

List APIs use `page`, `page_size`, and, where supported, `search`; paginated
responses return `data` and `meta`. The frontend renders backend errors, loading
states and true empty results. Overview figures are derived from API totals. It
does not contain sample metrics, charts or security incidents.

The browser API client sends the HttpOnly session cookie, obtains a CSRF token
for mutations, redirects to sign-in when the session expires, and maps server
errors to typed API errors. Agent suspend/resume and approval review require a
confirmation dialog and show success only after the API confirms the mutation.
One-time agent credentials are returned by the backend and are never persisted
in browser storage.

## Current backend limits

Tools and policies are read-only because their authoring APIs and an integrated
policy evaluation gateway are not available yet. Approval and agent event
records are owner-scoped; this backend has no organization/tenant model for
cross-user security-team views. The gateway does not accept tool calls yet, so
authorization-event and approval lists can correctly be empty. No gateway logic
or policy decision is implemented in the frontend.

## Tests

`pnpm test` runs component and health-route tests. `pnpm test:e2e` checks the
unauthenticated redirect and generic sign-in errors. It also checks all nine
dashboard routes when `E2E_EMAIL` and `E2E_PASSWORD` point to a development-only
test administrator in the configured local backend. The E2E suite does not
create or seed that identity.

Docker builds keep standalone output enabled. If a local host cannot copy the
standalone traced dependency tree, set `NEXT_STANDALONE_OUTPUT=false` for a
standard Next.js server build; this mode is intended for local verification.
