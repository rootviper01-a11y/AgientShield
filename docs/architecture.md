# AgentShield — Autonomous AI Agent Permission Firewall
## System Architecture & Implementation Roadmap

> **Status:** Implemented foundation; remaining roadmap phases are tracked in
> [PROJECT_CONTEXT.md](../PROJECT_CONTEXT.md)  
> **Date:** 2026-11-02  
> **Version:** 1.1 — MVP Architecture  

---

## Table of Contents

1. [System Architecture](#a-system-architecture)
2. [Component Responsibilities](#b-component-responsibilities)
3. [Frontend / Backend Boundaries](#c-frontendbackend-boundaries)
4. [Database Entity Relationships](#d-database-entity-relationships)
5. [API Design](#e-api-design)
6. [Security Gateway Execution Lifecycle](#f-security-gateway-execution-lifecycle)
7. [Threat Model and Trust Boundaries](#g-threat-model-and-trust-boundaries)
8. [Authentication and Authorization Design](#h-authentication-and-authorization-design)
9. [Repository Folder Structure](#i-repository-folder-structure)
10. [Development Environment Requirements](#j-development-environment-requirements)
11. [Testing Strategy](#k-testing-strategy)
12. [Incremental Implementation Roadmap](#l-incremental-implementation-roadmap)
13. [Major Technical Risks and Mitigations](#m-major-technical-risks-and-mitigations)
14. [Key Design Decisions](#key-design-decisions)
15. [Assumptions](#assumptions)

---

## A. System Architecture

### High-Level Overview

```
┌─────────────────────────────────────────────────────────────────────┐
│                        AgentShield Platform                         │
│                                                                     │
│  ┌──────────────┐     ┌─────────────────────────────────────────┐  │
│  │   Next.js    │     │              FastAPI Backend             │  │
│  │  Dashboard   │────▶│                                         │  │
│  │  (Port 3000) │     │  ┌─────────────┐  ┌─────────────────┐  │  │
│  └──────────────┘     │  │  Auth Layer │  │  Admin API      │  │  │
│                       │  │  /auth/*    │  │  /api/v1/*      │  │  │
│  ┌──────────────┐     │  └─────────────┘  └─────────────────┘  │  │
│  │  AI Agents   │     │                                         │  │
│  │  (SDK/MCP)   │────▶│  ┌─────────────────────────────────┐   │  │
│  └──────────────┘     │  │     Security Gateway             │   │  │
│                       │  │     /gateway/v1/*                │   │  │
│                       │  │                                  │   │  │
│                       │  │  1. Authenticate Agent Identity  │   │  │
│                       │  │  2. Validate Tool-Call Schema    │   │  │
│                       │  │  3. Evaluate RBAC/ABAC Policies  │   │  │
│                       │  │  4. Detect Sensitive Data        │   │  │
│                       │  │  5. Check Prompt Injection Risk  │   │  │
│                       │  │  6. Enforce Decision             │   │  │
│                       │  │     ALLOW / DENY / PENDING       │   │  │
│                       │  │  7. Write Audit Log              │   │  │
│                       │  └─────────────────────────────────┘   │  │
│                       │                                         │  │
│                       │  ┌─────────────────────────────────┐   │  │
│                       │  │     Approval Engine              │   │  │
│                       │  │     (async, DB-backed)           │   │  │
│                       │  └─────────────────────────────────┘   │  │
│                       └─────────────────────────────────────────┘  │
│                                │              │                     │
│                    ┌───────────┘              └──────────┐         │
│                    ▼                                     ▼         │
│           ┌──────────────┐                    ┌──────────────┐    │
│           │  PostgreSQL  │                    │    Redis     │    │
│           │  (Primary    │                    │  (Rate limit │    │
│           │   Store)     │                    │   + Session) │    │
│           └──────────────┘                    └──────────────┘    │
└─────────────────────────────────────────────────────────────────────┘
```

### Architectural Layers

| Layer | Technology | Responsibility |
|-------|-----------|----------------|
| **Presentation** | Next.js 14 + React + TypeScript | Dashboard UI, approval workflows, policy management |
| **API Gateway** | FastAPI (Python 3.12) | Auth, routing, request validation |
| **Security Gateway** | FastAPI router (dedicated prefix) | Tool-call interception and decision enforcement |
| **Policy Engine** | Pure Python module | RBAC + ABAC evaluation, isolated from I/O |
| **Approval Engine** | FastAPI + DB polling | Async human-in-the-loop flows |
| **Audit Log** | Structured JSON → PostgreSQL | Tamper-evident event records |
| **Data** | PostgreSQL 16 | All persistent state |
| **Cache/Rate-limit** | Redis 7 | Session tokens, rate-limit counters |

> **Why FastAPI over Django?** FastAPI's async-native model matches the latency requirements of intercepting live agent calls. Pydantic v2 gives us zero-overhead schema validation on every inbound tool call. Django would add ORM and view overhead with no benefit for an API-first product.

> **Why monolithic backend first?** The requirements call for "simple enough to implement and test incrementally." A single FastAPI process with logically separated modules (gateway, admin, auth) can be extracted into services later with minimal refactoring. Premature microservice decomposition at MVP stage adds infrastructure complexity without capability gain.

---

## B. Component Responsibilities

### 1. Security Gateway (`/gateway/v1/`)

**The single most critical component.** Intercepts every tool call from registered AI agents.

- Authenticates the calling agent via an opaque `ask_...` API key
  (`Authorization: Bearer`); no JWT is issued to agents
- Validates the tool-call payload schema against registered tool definitions
- Evaluates the call against all applicable security policies (RBAC + ABAC)
- Runs sensitive-data detectors on arguments
- Scores prompt-injection risk signals
- Enforces one of three decisions: `ALLOW`, `DENY`, `PENDING_APPROVAL`
- **Never returns `ALLOW` unless all checks pass**
- Writes a structured audit event regardless of outcome
- On any internal error, returns `DENY` (fail-closed)

### 2. Policy Engine (`backend/app/policies/`)

- **Pure computation module — no database or network I/O allowed inside evaluation**
- Accepts a frozen `EvaluationContext` (agent, tool, arguments, user context) and a list of applicable `Policy` objects
- Returns a `PolicyDecision` with reason codes and matched policy IDs
- Supports RBAC (role-based) and ABAC (attribute-based) rule types
- Designed so every decision path is unit-testable without a running server

### 3. Auth Service (`/auth/`)

- Authenticates dashboard users with email + Argon2id password verification
- Issues **opaque, random session tokens** (not JWTs) and stores the SHA-256
  hash of the token as a Redis key: `session:{token_hash}`
- Sends the raw token only in the `agentshield_session` cookie
  (`HttpOnly`, `SameSite=Strict`, `Secure` in production)
- Returns a per-session CSRF token in the login/refresh response body; only a
  SHA-256 digest of it is stored in Redis
- Rotates the session token on refresh; logout, password change, and auth-version
  changes invalidate server-side state immediately
- Issues and rotates agent API keys (Argon2id hash + SHA-256 lookup fingerprint)
- Loads the user and roles from PostgreSQL on every request; role membership is
  never trusted from the cookie or frontend
- NEVER trusts authorization decisions from the frontend

> **JWT clarification:** the current implementation does **not** issue or accept
> JWTs for dashboard users or agents. Redis-backed opaque sessions were chosen
> because they can be revoked immediately. The `python-jose` dependency remains
> in the backend manifest for potential future integrations but is unused by the
> authentication path. `docs/authentication.md` is the authoritative operational
> reference.

### 4. Admin API (`/api/v1/`)

- CRUD for: Agents, Tools, Policies, Users, Roles
- Approval queue management
- Audit log query and export
- Emergency agent suspension endpoint
- Policy simulation endpoint (dry-run without side effects)
- All endpoints require authenticated + authorized user session

### 5. Approval Engine

- Stores `PENDING_APPROVAL` tool calls in PostgreSQL with TTL
- Notifies approvers (email/webhook in future; DB polling for MVP)
- Approver accepts or rejects via dashboard
- Gateway polls or receives webhook to unblock waiting agent call
- Expired pending approvals default to `DENY`

### 6. Audit Logger

- Every gateway event writes a structured record:
  ```json
  {
    "event_id": "uuid",
    "timestamp": "ISO-8601",
    "agent_id": "...",
    "tool_name": "...",
    "decision": "ALLOW|DENY|PENDING",
    "policy_ids_evaluated": [...],
    "matched_policy_id": "...",
    "risk_signals": {...},
    "actor_user_id": "...",
    "request_hash": "sha256 of sanitized payload"
  }
  ```
- Secrets and PII are **never** written to audit logs; only hashes or redacted placeholders
- Audit records are append-only (no UPDATE or DELETE on audit table)

### 7. Next.js Frontend

- Server-side rendered (SSR) for auth-gated pages
- All data fetched from backend API — no direct DB access
- No security enforcement logic lives in the frontend
- Role-based UI rendering (hide controls users can't use) backed by server-side enforcement

---

## C. Frontend/Backend Boundaries

### Hard Rules

1. **The frontend NEVER makes security decisions.** It may hide UI elements based on role, but every protected action is re-checked server-side.
2. **All API calls from the frontend carry a session cookie** (HttpOnly, Secure, SameSite=Strict). JWTs are not stored in localStorage.
3. **The frontend never receives raw secrets** — agent API keys are shown once at creation (masked), never returned again in API responses.
4. **Policy evaluation results shown in the UI are read from the audit log**, not computed by the frontend.

### Boundary Diagram

```
Frontend (Browser)          │  Backend (Server)
─────────────────────────────┼──────────────────────────────────────
Next.js renders dashboard   │  FastAPI validates session
User clicks "Suspend Agent" │──▶ POST /api/v1/agents/{id}/suspend
UI shows "suspended" state  │◀── 200 OK (after DB write + audit log)
                             │
User views audit log         │  FastAPI queries DB, returns paginated
UI renders table             │◀── GET /api/v1/audit-log?page=1
(never computed client-side) │
                             │
Agent calls gateway          │  Gateway intercepts, evaluates, decides
(NOT from browser)           │  ALLOW / DENY / PENDING
                             │  Agent SDK receives response
```

### Data the Frontend May Receive

| Data | Allowed? | Reason |
|------|----------|--------|
| Agent name, status, metadata | ✅ Yes | Non-sensitive |
| Policy rules (redacted) | ✅ Yes | For display/editing |
| Audit log records | ✅ Yes | Sanitized, no raw secrets |
| Agent API key (on creation only) | ✅ Once | Masked thereafter |
| Password hashes | ❌ Never | Stay in DB only |
| Session secrets / signing keys | ❌ Never | Backend-only |
| Raw tool-call arguments with PII | ❌ No | Only redacted/hashed form |

---

## D. Database Entity Relationships

### Core Entities

```
┌─────────────┐       ┌─────────────────┐       ┌───────────────┐
│    users    │       │     agents      │       │     tools     │
│─────────────│       │─────────────────│       │───────────────│
│ id (PK)     │       │ id (PK)         │       │ id (PK)       │
│ email       │──┐    │ name            │──┐    │ name          │
│ pw_hash     │  │    │ description     │  │    │ description   │
│ is_active   │  │    │ owner_user_id──▶│  │    │ schema_json   │
│ created_at  │  │    │ api_key_hash    │  │    │ is_active     │
│ last_login  │  │    │ is_suspended    │  │    │ created_at    │
└─────────────┘  │    │ suspension_rsn  │  │    └───────────────┘
                 │    │ created_at      │  │          │
┌─────────────┐  │    │ metadata_json   │  │          │
│    roles    │  │    └─────────────────┘  │    ┌─────┴─────────┐
│─────────────│  │            │            │    │ agent_tool    │
│ id (PK)     │  │            │            │    │ _permissions  │
│ name        │  │    ┌───────┘            │    │───────────────│
│ description │  │    │                    └───▶│ agent_id (FK) │
└─────────────┘  │    ▼                         │ tool_id (FK)  │
       │         │  ┌───────────────┐           │ is_allowed    │
       │         │  │ user_roles    │           └───────────────┘
┌──────┴──────┐  │  │───────────────│
│    role_    │  │  │ user_id (FK)──┘
│ permissions │  └─▶│ role_id (FK)  │
│─────────────│     └───────────────┘
│ role_id(FK) │
│ permission  │     ┌─────────────────────────────────────────────┐
│ resource    │     │                  policies                   │
└─────────────┘     │─────────────────────────────────────────────│
                    │ id (PK)                                     │
                    │ name                                        │
                    │ type: RBAC | ABAC                           │
                    │ priority (lower = higher priority)          │
                    │ effect: ALLOW | DENY                        │
                    │ conditions_json  ← ABAC conditions          │
                    │ role_id (FK, nullable) ← RBAC target        │
                    │ tool_id (FK, nullable) ← scoped to tool     │
                    │ agent_id (FK, nullable) ← scoped to agent   │
                    │ is_active                                   │
                    │ created_by (FK → users)                     │
                    │ created_at, updated_at                      │
                    └─────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────┐
│                     tool_call_events                              │
│ (APPEND-ONLY — no UPDATE, no DELETE)                             │
│──────────────────────────────────────────────────────────────────│
│ id (PK, UUID)                                                    │
│ agent_id (FK)                                                    │
│ tool_id (FK)                                                     │
│ decision: ALLOW | DENY | PENDING_APPROVAL | EXPIRED              │
│ decision_reason                                                  │
│ matched_policy_id (FK, nullable)                                 │
│ risk_score (float 0-1)                                           │
│ risk_signals_json  ← redacted/hashed signals only               │
│ arguments_hash (SHA-256 of sanitized args)                       │
│ request_id (UUID, from agent SDK header)                         │
│ caller_ip                                                        │
│ created_at (indexed)                                             │
└──────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────┐
│                    approval_requests                              │
│──────────────────────────────────────────────────────────────────│
│ id (PK, UUID)                                                    │
│ tool_call_event_id (FK → tool_call_events)                       │
│ status: PENDING | APPROVED | REJECTED | EXPIRED                  │
│ requested_at                                                     │
│ expires_at  ← Gateway denies if TTL passes                       │
│ reviewed_by (FK → users, nullable)                               │
│ reviewed_at                                                      │
│ review_note                                                      │
└──────────────────────────────────────────────────────────────────┘
```

### Key Design Decisions in the Schema

- **`tool_call_events` is append-only**: audit integrity — no one can delete or modify logged decisions.
- **`api_key_hash`**: the raw API key is shown once and never stored. Only its bcrypt/argon2 hash lives in the DB.
- **`conditions_json`**: ABAC conditions stored as structured JSON, evaluated by the policy engine — not as raw SQL to prevent injection.
- **`approval_requests.expires_at`**: enforces TTL so `PENDING` never hangs forever; defaults to `DENY` on expiry.

---

## E. API Design

### Base URLs

| Router | Base Path | Consumers |
|--------|-----------|-----------|
| Auth | `/auth/` | Dashboard users, agent onboarding |
| Admin API | `/api/v1/` | Dashboard (authenticated users) |
| Security Gateway | `/gateway/v1/` | AI agent SDKs, MCP clients |
| Health | `/health` | Docker, load balancer |

---

### Auth Endpoints

```
POST   /auth/login                  — Email + password → session cookie + CSRF token
POST   /auth/logout                 — Invalidate session in Redis
POST   /auth/refresh                — Rotate session token
GET    /auth/me                     — Current user profile
POST   /auth/change-password        — Authenticated password change
```

---

### Admin API: Agents

```
POST   /api/v1/agents               — Register new agent (returns name + one-time API key)
GET    /api/v1/agents               — List agents (paginated, filtered by owner)
GET    /api/v1/agents/{id}          — Get agent detail
PATCH  /api/v1/agents/{id}          — Update metadata
POST   /api/v1/agents/{id}/suspend  — Emergency suspension (writes audit event)
POST   /api/v1/agents/{id}/resume   — Lift suspension
POST   /api/v1/agents/{id}/rotate-key — Rotate API key (old key invalidated immediately)
DELETE /api/v1/agents/{id}          — Soft delete
```

---

### Admin API: Tools

```
POST   /api/v1/tools                — Register tool + JSON schema
GET    /api/v1/tools                — List tools
GET    /api/v1/tools/{id}           — Get tool + schema
PATCH  /api/v1/tools/{id}           — Update schema
DELETE /api/v1/tools/{id}           — Soft delete
```

---

### Admin API: Policies

```
POST   /api/v1/policies             — Create policy
GET    /api/v1/policies             — List policies (filterable by type, agent, tool)
GET    /api/v1/policies/{id}        — Get policy detail
PATCH  /api/v1/policies/{id}        — Update policy
DELETE /api/v1/policies/{id}        — Soft delete (never hard delete active policies)
POST   /api/v1/policies/simulate    — Dry-run: what decision would this call get? (no side effects)
```

---

### Admin API: Users and Roles

```
POST   /api/v1/users                — Create user (admin only)
GET    /api/v1/users                — List users
PATCH  /api/v1/users/{id}           — Update user
POST   /api/v1/users/{id}/assign-role — Assign role
DELETE /api/v1/users/{id}/roles/{role_id} — Remove role

GET    /api/v1/roles                — List roles
POST   /api/v1/roles                — Create role
PATCH  /api/v1/roles/{id}           — Update role
```

---

### Admin API: Audit Log

```
GET    /api/v1/audit-log            — Query events (filters: agent, tool, decision, date range)
GET    /api/v1/audit-log/{event_id} — Single event detail
GET    /api/v1/audit-log/export     — Download as JSON or CSV (rate-limited)
```

---

### Admin API: Approvals

```
GET    /api/v1/approvals            — List pending approval requests
GET    /api/v1/approvals/{id}       — Get single request
POST   /api/v1/approvals/{id}/approve — Approve (reviewer role required)
POST   /api/v1/approvals/{id}/reject  — Reject with reason
```

---

### Security Gateway

```
POST   /gateway/v1/tool-call        — Primary interception endpoint
                                      Auth: Agent API key (Authorization: Bearer)
                                      Body: { agent_id, tool_name, arguments, request_id }
                                      Response:
                                        200 ALLOW  → { decision: "ALLOW", event_id }
                                        200 DENY   → { decision: "DENY", reason, event_id }
                                        202 PENDING → { decision: "PENDING_APPROVAL",
                                                         approval_id, poll_url, event_id }

GET    /gateway/v1/approval/{approval_id}/status — Agent polls for approval outcome
                                      Auth: Same agent API key
                                      Response: { status: PENDING|APPROVED|REJECTED|EXPIRED }

GET    /gateway/v1/health           — Unauthenticated liveness check
```

> **Why a dedicated `/gateway/` prefix?**  
> Gateway endpoints have different authentication (API key, not session cookie), different rate limits, different SLAs, and must remain operationally isolated from admin endpoints. Keeping them on a separate prefix makes it possible to apply different middleware stacks, separate rate-limit Redis key namespaces, and eventually move to a separate process or service without changing agent SDK URLs.

---

### Common Response Conventions

- All responses: `Content-Type: application/json`
- Error shape: `{ "error": { "code": "POLICY_DENIED", "message": "...", "event_id": "..." } }`
- Success shape: `{ "data": {...}, "meta": { "request_id": "..." } }`
- No stack traces in production error responses
- HTTP 422 for validation errors (Pydantic)
- HTTP 403 for authorization failures (never 401 after login)
- HTTP 500 with generic message only; details go to server logs

---

## F. Security Gateway Execution Lifecycle

This is the critical path for every protected tool call:

```
Agent SDK
  │
  ▼
POST /gateway/v1/tool-call
  │
  ├─► [Step 1] Parse & Validate Request Schema (Pydantic)
  │     FAIL → 422 Unprocessable Entity (no audit log: malformed request)
  │
  ├─► [Step 2] Authenticate Agent Identity
  │     - Extract Bearer token
  │     - Hash it (argon2) and look up in DB
  │     - Check agent.is_suspended == False
  │     - Check agent.is_active == True
  │     FAIL → 401 Unauthorized + write DENY audit event
  │
  ├─► [Step 3] Validate Tool Registration
  │     - Confirm tool_name is registered in DB
  │     - Validate arguments against tool's JSON schema
  │     - Confirm agent has tool access (agent_tool_permissions)
  │     FAIL → 403 + DENY audit event
  │
  ├─► [Step 4] Load Applicable Policies
  │     - Query: policies for this agent + tool + agent's roles
  │     - Sort by priority (lower number = evaluated first)
  │     - Short-circuit on first DENY match (deny wins)
  │
  ├─► [Step 5] Evaluate Policy Engine (pure function, no I/O)
  │     - Build EvaluationContext from frozen data
  │     - Run RBAC checks: does agent's role allow this tool?
  │     - Run ABAC checks: do argument attributes match conditions?
  │     - Aggregate decision: ALLOW / DENY / PENDING_APPROVAL
  │
  ├─► [Step 6] Sensitive Data Scan (parallel with policy eval)
  │     - Regex + pattern matching on argument values
  │     - Detect: credit cards, SSNs, API keys, PII patterns
  │     - If DENY threshold exceeded: force DENY regardless of policy
  │     - Elevate risk_score in audit log
  │
  ├─► [Step 7] Prompt Injection Risk Scoring
  │     - Pattern-match known injection sequences in string arguments
  │     - If risk_score > configured threshold: force PENDING or DENY
  │     - Risk signal stored in audit log (not the raw argument)
  │
  ├─► [Step 8] Enforce Decision
  │     │
  │     ├─► ALLOW:
  │     │     Write audit event (decision=ALLOW)
  │     │     Return 200 { decision: "ALLOW", event_id }
  │     │
  │     ├─► DENY:
  │     │     Write audit event (decision=DENY, reason)
  │     │     Return 200 { decision: "DENY", reason, event_id }
  │     │     (200 not 403: the gateway itself succeeded; the tool is denied)
  │     │
  │     └─► PENDING_APPROVAL:
  │           Write audit event (decision=PENDING_APPROVAL)
  │           Create approval_requests record with TTL
  │           Return 202 { decision: "PENDING_APPROVAL", approval_id, poll_url, event_id }
  │
  └─► [Step 9] Error Handling (any unhandled exception)
        - Catch-all middleware catches exception
        - Write audit event (decision=DENY, reason="INTERNAL_ERROR")
        - Return 200 { decision: "DENY", reason: "SECURITY_CHECK_FAILED" }
        - Log full exception to server logs (never to client)
        ← FAIL CLOSED: unknown = denied
```

### Gateway Invariants

1. **A DENY response is always returned when any check fails.** There is no code path that returns ALLOW when a check has not been completed.
2. **The audit event is always written before the response is returned.** The audit write is not fire-and-forget.
3. **The policy engine is a pure function.** It cannot make network calls, cannot query the DB, and has no side effects. Testable in isolation.
4. **Execution is strictly sequential for Steps 1–4.** Steps 5–7 can run in parallel within the gateway, but Step 8 waits for all.

---

## G. Threat Model and Trust Boundaries

### Trust Zones

```
┌────────────────────────────────────────────────────────────┐
│  UNTRUSTED ZONE                                            │
│  ┌─────────────────┐    ┌──────────────────────────────┐  │
│  │  AI Agents      │    │  Dashboard Users (Browser)   │  │
│  │  (API key auth) │    │  (Session cookie auth)       │  │
│  └────────┬────────┘    └──────────────┬───────────────┘  │
│           │                            │                   │
└───────────┼────────────────────────────┼───────────────────┘
            │                            │
            ▼                            ▼
┌───────────────────────────────────────────────────────────┐
│  TRUSTED PERIMETER — FastAPI Backend                      │
│  All inputs validated. All calls authenticated.           │
│  All decisions logged.                                    │
└───────────────────────────────────────────────────────────┘
            │
            ▼
┌───────────────────────────────────────────────────────────┐
│  INTERNAL TRUSTED ZONE                                    │
│  PostgreSQL + Redis (not exposed to internet)             │
└───────────────────────────────────────────────────────────┘
```

### Threat Actors and Mitigations

| Threat Actor | Attack Vector | Mitigation |
|---|---|---|
| **Malicious AI Agent** | Send forged tool call bypassing auth | API key hash verification; every call authenticated |
| **Compromised Agent** | Exfiltrate data via allowed tools | ABAC policies limit argument values; sensitive data scan |
| **Prompt Injection** | Agent is injected with instructions to abuse tools | Step 7 injection scoring; policy can force PENDING |
| **Rogue Dashboard User** | Modify policies to allow their own tools | RBAC on admin API; audit log on all policy changes |
| **API Key Theft** | Stolen API key used from attacker machine | Key rotation endpoint; key used = audit trail; rate limiting |
| **Session Hijacking** | Steal dashboard user session | HttpOnly + Secure + SameSite cookies; short session TTL; Redis-backed invalidation |
| **Horizontal Privilege Escalation** | User A accesses User B's agents | Ownership check on every agent endpoint |
| **Policy Logic Bypass** | Craft arguments to evade ABAC rules | Policy engine is pure + unit-tested; deny-by-default |
| **Audit Log Tampering** | Modify past decisions | Append-only table; no UPDATE/DELETE granted to app user |
| **Denial of Service** | Flood gateway with tool calls | Rate limiting per agent API key (Redis) |
| **Secrets in Logs** | Error logs expose API keys or PII | Structured logging with explicit field allowlist; no raw arguments |
| **Mass Assignment** | POST body overrides hidden fields | Pydantic schemas with explicit field definitions; no `**kwargs` passthrough |
| **SQL Injection** | Malformed policy conditions or tool args | SQLAlchemy ORM only; parameterized queries; JSON conditions evaluated in Python |
| **Insecure Deserialization** | Malformed JSON in tool arguments | Pydantic strict mode; no `eval`, no `pickle` |

### What AgentShield Does NOT Protect Against (MVP Scope)

- **Compromised backend server** — OS-level compromise is outside application scope
- **Database encryption at rest** — Assumed to be provided by deployment environment
- **Network-level attacks** — Assumed to be mitigated by TLS + firewall
- **Social engineering of approvers** — UX and process problem, not a code problem

---

## H. Authentication and Authorization Design

### User Authentication (Dashboard)

The real implementation is described below. It uses server-side Redis sessions,
not JWTs.

```
Login Flow:
  1. POST /auth/login { email, password }
  2. Backend: rate-limit by source IP, verify password with Argon2id
  3. On match: generate random opaque session token (32 bytes / 64 hex chars)
  4. Store in Redis: key=session:{sha256(token)},
       value={user_id, csrf_hash, auth_version, expires_at}
     The raw token is never stored server-side.
  5. Return HttpOnly + SameSite=Strict cookie (`agentshield_session`);
     `Secure` is added when ENVIRONMENT=production
  6. Return a CSRF token in the response body. The client keeps it in memory
     (not localStorage) and sends it as `X-CSRF-Token`.

Subsequent Requests:
  7. The `authenticated_user` FastAPI dependency extracts the cookie token
  8. Hashes it with SHA-256 and looks up the Redis session
  9. Validates expiry and auth version, then loads the user + roles from PostgreSQL
 10. For POST/PATCH/PUT/DELETE, requires a matching `X-CSRF-Token`
 11. Any 401 → client redirects to /login

Session Security:
  - TTL: 8 hours for normal users, 4 hours for users holding `super_admin`
  - Sliding expiry: authenticated activity refreshes the Redis TTL and cookie
  - `POST /auth/refresh` rotates the session token and CSRF token
  - Redis invalidation on logout, password change, or auth-version change
  - CSRF token required on all mutating requests (POST/PATCH/PUT/DELETE)
  - No JWT is issued; there is no client-readable session payload
```

### Agent Authentication (Gateway)

```
Agent API Key:
  1. On agent creation: generate 32-byte random key, format as "ask_{base64url}"
  2. Hash with argon2id, store ONLY the hash in agents.api_key_hash
  3. Return the raw key to the operator ONCE — never stored, never shown again
  4. On gateway call: Authorization: Bearer ask_{key}
  5. Gateway hashes the provided key, queries DB by hash
  6. Validates agent is active and not suspended

Key Rotation:
  7. POST /api/v1/agents/{id}/rotate-key
  8. New key generated and hash stored
  9. Old key immediately invalid
  10. Audit event written for key rotation
```

### Authorization: RBAC

| Role | Permissions |
|------|-------------|
| `super_admin` | All operations, including user management and emergency controls |
| `admin` | Agent/tool/policy CRUD, audit log access, approval management |
| `reviewer` | Approve or reject pending tool calls; view audit log |
| `operator` | View agents, tools, policies; cannot modify |
| `agent` | (Not a user role) — gateway-only identity |

**RBAC enforcement happens in a dependency injected into every admin endpoint.** The dependency factory `require_permission(resource, permission)` (for example `require_permission("agents", "update")`) loads the authenticated user's `(role → role_permissions)` grants from PostgreSQL and compares the requested `(resource, permission)` pair. It raises HTTP 403 and writes an `AUTHORIZATION_DENIED` security event if the check fails — the endpoint handler code never runs. The `super_admin` role is handled as an explicit server-side bypass and is not grantable through the API.

### Authorization: ABAC (Policy Engine)

ABAC conditions are evaluated at gateway time against the `EvaluationContext`:

```python
# Example ABAC condition (stored as JSON in policies.conditions_json):
{
  "operator": "AND",
  "conditions": [
    { "attribute": "agent.metadata.environment", "op": "eq", "value": "production" },
    { "attribute": "tool.name", "op": "in", "value": ["send_email", "delete_file"] },
    { "attribute": "arguments.recipient_domain", "op": "not_in", "value": ["@competitor.com"] }
  ]
}
```

The policy engine evaluates these conditions against actual runtime values, never via string interpolation or `eval()`.

---

## I. Repository Folder Structure

```
agentshield/
│
├── backend/
│   ├── app/
│   │   ├── __init__.py
│   │   ├── main.py                    ← FastAPI app factory
│   │   ├── config.py                  ← Settings via pydantic-settings
│   │   │
│   │   ├── auth/
│   │   │   ├── router.py              ← /auth/* endpoints
│   │   │   ├── service.py             ← Login, session, key logic
│   │   │   ├── dependencies.py        ← FastAPI deps: require_user, require_role
│   │   │   └── schemas.py
│   │   │
│   │   ├── gateway/
│   │   │   ├── router.py              ← /gateway/v1/* endpoints
│   │   │   ├── service.py             ← Orchestrates Steps 1–9
│   │   │   ├── schemas.py             ← ToolCallRequest, GatewayResponse
│   │   │   ├── sensitive_data.py      ← Pattern detection
│   │   │   └── injection_scorer.py    ← Prompt injection heuristics
│   │   │
│   │   ├── policies/
│   │   │   ├── engine.py              ← PURE function: evaluate(context, policies) → decision
│   │   │   ├── models.py              ← EvaluationContext, PolicyDecision, Policy dataclasses
│   │   │   └── conditions.py          ← ABAC condition evaluators
│   │   │
│   │   ├── api/
│   │   │   ├── v1/
│   │   │   │   ├── agents.py
│   │   │   │   ├── tools.py
│   │   │   │   ├── policies.py
│   │   │   │   ├── users.py
│   │   │   │   ├── roles.py
│   │   │   │   ├── audit_log.py
│   │   │   │   └── approvals.py
│   │   │   └── router.py              ← Mounts all v1 routers
│   │   │
│   │   ├── models/                    ← SQLAlchemy ORM models
│   │   │   ├── base.py
│   │   │   ├── user.py
│   │   │   ├── agent.py
│   │   │   ├── tool.py
│   │   │   ├── policy.py
│   │   │   ├── tool_call_event.py
│   │   │   └── approval_request.py
│   │   │
│   │   ├── db/
│   │   │   ├── session.py             ← Async SQLAlchemy engine + session factory
│   │   │   └── base.py                ← Declarative base
│   │   │
│   │   ├── core/
│   │   │   ├── security.py            ← Password hashing, key generation
│   │   │   ├── audit.py               ← Audit event writer
│   │   │   ├── rate_limit.py          ← Redis-backed rate limiter
│   │   │   └── errors.py              ← Custom exceptions + handlers
│   │   │
│   │   └── schemas/                   ← Shared Pydantic schemas
│   │       ├── common.py
│   │       ├── agent.py
│   │       ├── tool.py
│   │       └── policy.py
│   │
│   ├── migrations/                    ← Alembic migration scripts
│   │   ├── env.py
│   │   ├── script.py.mako
│   │   └── versions/
│   │
│   ├── tests/
│   │   ├── conftest.py                ← Pytest fixtures, test DB, test client
│   │   ├── unit/
│   │   │   ├── test_policy_engine.py  ← Pure function tests (no DB)
│   │   │   ├── test_sensitive_data.py
│   │   │   └── test_injection_scorer.py
│   │   ├── integration/
│   │   │   ├── test_auth.py
│   │   │   ├── test_agents.py
│   │   │   ├── test_gateway.py        ← Critical: ALLOW/DENY/PENDING paths
│   │   │   ├── test_policies.py
│   │   │   └── test_approvals.py
│   │   └── security/
│   │       ├── test_auth_bypass.py    ← Attempt to call endpoints without auth
│   │       ├── test_privilege_escalation.py
│   │       └── test_gateway_invariants.py ← Verify fail-closed behavior
│   │
│   ├── alembic.ini
│   ├── pyproject.toml
│   └── Dockerfile
│
├── frontend/
│   ├── src/
│   │   ├── app/                       ← Next.js App Router
│   │   │   ├── (auth)/
│   │   │   │   └── login/page.tsx
│   │   │   ├── (dashboard)/
│   │   │   │   ├── layout.tsx         ← Auth gate: redirect if no session
│   │   │   │   ├── agents/
│   │   │   │   ├── tools/
│   │   │   │   ├── policies/
│   │   │   │   ├── audit-log/
│   │   │   │   ├── approvals/
│   │   │   │   └── settings/
│   │   │   └── api/                   ← Next.js API routes (proxy to backend)
│   │   │
│   │   ├── components/
│   │   │   ├── ui/                    ← Primitive UI components
│   │   │   ├── agents/
│   │   │   ├── policies/
│   │   │   ├── audit/
│   │   │   └── approvals/
│   │   │
│   │   ├── lib/
│   │   │   ├── api-client.ts          ← Typed fetch wrapper (no raw fetch in components)
│   │   │   ├── auth.ts                ← Session helpers (server-side only)
│   │   │   └── types.ts               ← Shared TypeScript types
│   │   │
│   │   └── hooks/                     ← React hooks (data fetching, UI state)
│   │
│   ├── public/
│   ├── package.json
│   ├── tsconfig.json
│   ├── tailwind.config.ts
│   ├── next.config.ts
│   └── Dockerfile
│
├── docs/
│   ├── architecture.md                ← This document
│   ├── api-reference.md
│   ├── deployment.md
│   ├── threat-model.md
│   └── development.md
│
├── docker/
│   ├── docker-compose.yml             ← Dev environment
│   ├── docker-compose.prod.yml        ← Production overrides
│   ├── postgres/
│   │   └── init.sql                   ← DB user creation with least-privilege grants
│   └── nginx/
│       └── nginx.conf                 ← Reverse proxy (optional for prod)
│
├── scripts/
│   ├── setup-dev.sh                   ← One-command dev bootstrap
│   ├── run-tests.sh
│   └── create-admin.py                ← One-time superadmin creation CLI
│
└── .env.example                       ← Template; real .env is gitignored
```

---

## J. Development Environment Requirements

### Prerequisites

| Tool | Version | Purpose |
|------|---------|---------|
| Python | 3.12+ | Backend runtime |
| Node.js | 20 LTS | Frontend runtime |
| Docker Desktop | 4.x+ | PostgreSQL + Redis containers |
| `uv` (or `pip`) | latest | Python dependency management |
| `pnpm` | 9.x | Node package management |
| Git | any | Version control |

### Local Environment Setup

```
1. git clone <repo> && cd agentshield
2. cp .env.example .env         ← Fill in secrets
3. docker compose up -d db redis ← Start PostgreSQL + Redis
4. cd backend
   uv sync                       ← Install Python deps
   alembic upgrade head           ← Run migrations
   python scripts/create-admin.py ← Create first superadmin
   uvicorn app.main:app --reload  ← Start API on :8000
5. cd frontend
   pnpm install
   pnpm dev                       ← Start Next.js on :3000
```

### Environment Variables (.env.example)

```bash
# Database
DATABASE_URL=postgresql+asyncpg://agentshield:changeme@localhost:5432/agentshield
DATABASE_URL_SYNC=postgresql://agentshield:changeme@localhost:5432/agentshield  # Alembic

# Redis
REDIS_URL=redis://localhost:6379/0

# Security — CHANGE ALL OF THESE
SECRET_KEY=generate-with-secrets.token_hex-32-bytes
SESSION_TTL_SECONDS=28800

# Environment
ENVIRONMENT=development  # development | production
LOG_LEVEL=INFO

# Feature flags (MVP defaults)
REQUIRE_APPROVAL_FOR_RISK_SCORE_ABOVE=0.7
INJECTION_RISK_THRESHOLD=0.8
RATE_LIMIT_GATEWAY_PER_MINUTE=100

# Frontend
NEXT_PUBLIC_API_URL=http://localhost:8000  # Never put secrets here
```

### PostgreSQL Setup (Least-Privilege DB User)

```sql
-- docker/postgres/init.sql
CREATE USER agentshield WITH PASSWORD 'changeme';
CREATE DATABASE agentshield OWNER agentshield;

-- App user can NOT drop tables or modify schema
REVOKE ALL ON DATABASE agentshield FROM PUBLIC;
GRANT CONNECT ON DATABASE agentshield TO agentshield;

-- Alembic uses a separate migration user with DDL rights
CREATE USER agentshield_migrator WITH PASSWORD 'changeme2';
GRANT ALL PRIVILEGES ON DATABASE agentshield TO agentshield_migrator;
```

> **Why two DB users?** The running application never needs DDL rights. If the app user's credentials are compromised, the attacker cannot `DROP TABLE` or modify schema. Migrations run separately under the migrator user, not during application startup.

---

## K. Testing Strategy

### Test Pyramid

```
                    ┌──────┐
                    │  E2E │  ← Few: browser-level happy paths
                   ┌┴──────┴┐
                   │Security│  ← Auth bypass, privilege escalation
                  ┌┴────────┴┐
                  │Integration│  ← API endpoint tests with real DB
                 ┌┴──────────┴┐
                 │    Unit    │  ← Policy engine, detectors (pure functions)
                 └────────────┘
```

### Unit Tests (No DB, No Network)

**Priority 1 — Policy Engine**
- Every ALLOW/DENY/PENDING decision path
- Edge cases: empty policy list (→ DENY), conflicting policies (→ DENY wins), expired policy
- ABAC condition evaluation: every operator (eq, in, not_in, gt, lt, regex)

**Priority 2 — Sensitive Data Detector**
- Known patterns: credit card (Luhn check), SSN, email, phone, AWS key format
- Edge cases: partial matches, base64-encoded secrets

**Priority 3 — Injection Scorer**
- Known injection phrases: "ignore previous instructions", "jailbreak", role-switch commands
- Score thresholds correctly trigger PENDING or DENY

### Integration Tests (Test Database, Real API)

**Priority 1 — Gateway**
```python
# Every integration test verifies the HTTP response AND the audit log record.
def test_allowed_tool_call_writes_audit_event(): ...
def test_denied_by_rbac_writes_audit_event(): ...
def test_denied_when_agent_suspended(): ...
def test_denied_when_tool_not_registered(): ...
def test_pending_when_risk_above_threshold(): ...
def test_gateway_fails_closed_on_policy_engine_exception(): ...
def test_gateway_requires_valid_api_key(): ...
def test_gateway_rejects_expired_api_key(): ...
```

**Priority 2 — Auth**
```python
def test_login_success_sets_httponly_cookie(): ...
def test_login_fails_with_wrong_password(): ...
def test_logout_invalidates_redis_session(): ...
def test_expired_session_returns_401(): ...
def test_csrf_token_required_for_post(): ...
```

**Priority 3 — Admin API**
```python
def test_operator_cannot_create_policy(): ...
def test_user_cannot_access_other_users_agents(): ...
def test_audit_log_is_immutable(): ...  # Attempt UPDATE/DELETE → fail
def test_api_key_not_returned_after_creation(): ...
def test_suspended_agent_cannot_call_gateway(): ...
```

### Security Tests

```python
# tests/security/test_auth_bypass.py
def test_gateway_without_auth_returns_deny(): ...
def test_admin_without_session_returns_401(): ...
def test_cannot_forge_api_key(): ...

# tests/security/test_privilege_escalation.py
def test_reviewer_cannot_create_policy(): ...
def test_operator_cannot_suspend_agent(): ...
def test_user_a_cannot_modify_user_b_agent(): ...

# tests/security/test_gateway_invariants.py
def test_allow_never_returned_when_check_incomplete(): ...
def test_audit_event_always_written_before_response(): ...
def test_internal_error_causes_deny_not_allow(): ...
```

### Frontend Tests

- Component tests with Vitest + React Testing Library
- Auth-gated route tests (redirect without session)
- Form validation tests
- Approval workflow UI tests

### Test Configuration

```toml
# pyproject.toml
[tool.pytest.ini_options]
asyncio_mode = "auto"
testpaths = ["tests"]

[tool.coverage.report]
fail_under = 80         # Gateway module: 95% required
exclude_lines = ["pragma: no cover", "raise NotImplementedError"]
```

---

## L. Incremental Implementation Roadmap

### Phase 0: Foundation (Week 1–2)

**Goal:** Running development environment, no features yet.

- [ ] Repository structure created
- [ ] Docker Compose with PostgreSQL + Redis
- [ ] FastAPI app factory with health endpoint
- [ ] Alembic configured, base migration
- [ ] Pydantic settings wired to `.env`
- [ ] Pytest configured with async test client
- [ ] Next.js project initialized
- [ ] CI pipeline configured (linting, type checks, tests)

**Done when:** `GET /health` returns 200. Tests pass in CI.

---

### Phase 1: Identity (Week 3–4)

**Goal:** Users can log in and agents can be registered.

- [ ] `users` table + Alembic migration
- [ ] Password hashing (argon2id)
- [ ] POST /auth/login + Redis session + HttpOnly cookie
- [ ] GET /auth/me
- [ ] POST /auth/logout
- [ ] `agents` table + migration
- [ ] POST /api/v1/agents (creates agent + generates API key, returns once)
- [ ] GET /api/v1/agents
- [ ] `roles` + `user_roles` tables + default roles seeded
- [ ] RBAC dependency injected on all admin endpoints
- [ ] Auth integration tests

**Done when:** A user can log in, create an agent, receive an API key once, and list agents. Tests pass.

---

### Phase 2: Tool Registration (Week 5)

**Goal:** Tools can be registered with JSON schemas.

- [ ] `tools` table + migration
- [ ] `agent_tool_permissions` table
- [ ] POST/GET/PATCH /api/v1/tools
- [ ] JSON schema validation library wired
- [ ] Assign tools to agents (agent_tool_permissions)
- [ ] Tool schema validation tests

**Done when:** Tools are registered with JSON schemas. Agents can be assigned tool access.

---

### Phase 3: Security Gateway — MVP (Week 6–8)

**Goal:** The core enforcement loop works.

- [ ] Gateway router at `/gateway/v1/`
- [ ] Agent API key authentication middleware
- [ ] Tool-call schema validation
- [ ] `tool_call_events` table (append-only)
- [ ] Audit logger module
- [ ] Basic RBAC-only policy engine (pure function)
- [ ] `policies` table + migration
- [ ] POST/GET /api/v1/policies
- [ ] Gateway: ALLOW path (authenticated agent, registered tool, RBAC pass)
- [ ] Gateway: DENY path (suspended agent, unregistered tool, RBAC fail)
- [ ] Fail-closed error handler
- [ ] **All gateway integration tests**
- [ ] **All security invariant tests**

**Done when:** Gateway correctly ALLOWs and DENYs based on agent status and RBAC. Every decision has an audit log entry. Fail-closed verified by test.

---

### Phase 4: ABAC + Sensitive Data + Injection (Week 9–11)

**Goal:** Policy engine handles attribute-based rules, and risk signals influence decisions.

- [ ] ABAC condition evaluator (pure Python)
- [ ] Policy `conditions_json` schema defined
- [ ] Policy engine extended with ABAC
- [ ] Sensitive data detector (regex patterns + Luhn check)
- [ ] Injection risk scorer
- [ ] Risk signals stored in audit log (never raw args)
- [ ] Risk threshold config controls DENY vs PENDING escalation
- [ ] Unit tests for every detection pattern
- [ ] Integration tests: high-risk arg → PENDING/DENY

**Done when:** A tool call with a credit card number in arguments is denied or escalated. A suspected prompt injection is scored and escalated.

---

### Phase 5: Approval Workflow (Week 12–13)

**Goal:** PENDING decisions can be resolved by human reviewers.

- [ ] `approval_requests` table + TTL logic
- [ ] GET /api/v1/approvals (reviewer-only)
- [ ] POST /api/v1/approvals/{id}/approve
- [ ] POST /api/v1/approvals/{id}/reject
- [ ] GET /gateway/v1/approval/{id}/status (agent polls)
- [ ] TTL expiry job (background task or DB check on poll)
- [ ] Dashboard: approval queue UI
- [ ] Approval workflow integration tests

**Done when:** An agent tool call escalated to PENDING is visible in the dashboard, an approver accepts/rejects it, and the agent SDK receives the final outcome.

---

### Phase 6: Dashboard (Week 14–16)

**Goal:** Full frontend wired to real backend data.

- [ ] Next.js auth flow (login page, session cookie, redirect)
- [ ] Agent management pages (list, create, suspend, rotate key)
- [ ] Tool management pages
- [ ] Policy management pages (RBAC and ABAC editors)
- [ ] Audit log table with filters and export
- [ ] Approval queue page
- [ ] Emergency suspend button (wired to real endpoint, tested)
- [ ] Role-based UI (reviewer sees only approvals; operator sees read-only)
- [ ] Frontend component tests

**Done when:** All CRUD operations, the audit log, and the approval queue are functional in the browser and backed by real data.

---

### Phase 7: Policy Simulation + Emergency Controls (Week 17–18)

**Goal:** Operators can safely test policies before activating them.

- [ ] POST /api/v1/policies/simulate (dry-run, no audit event written, no real decision)
- [ ] POST /api/v1/agents/{id}/suspend (emergency, with mandatory reason field)
- [ ] POST /api/v1/agents/{id}/resume
- [ ] Dashboard: simulate panel
- [ ] Dashboard: emergency suspension button with confirmation dialog
- [ ] Simulation tests (confirm no side effects)

---

### Phase 8: Production Hardening (Week 19–20)

**Goal:** System is deployable to production.

- [ ] Structured JSON logging (no raw request bodies in logs)
- [ ] Rate limiting on gateway (Redis-backed per-agent counter)
- [ ] Rate limiting on auth endpoints
- [ ] Request ID tracing (X-Request-ID header propagated)
- [ ] Docker production Compose with proper secrets (not in image)
- [ ] Health check endpoints for PostgreSQL and Redis
- [ ] Alembic migration tested on production schema
- [ ] Security audit: review all endpoints for missing auth checks
- [ ] Load test: gateway under simulated agent traffic
- [ ] Documentation complete

---

### Future Enterprise Features (Post-MVP, Not in Initial Scope)

| Feature | Rationale for Deferral |
|---------|------------------------|
| MCP (Model Context Protocol) integration | Protocol finalization ongoing; add as a gateway adapter after core gateway is stable |
| Email/Slack notification for approvals | Requires external service config; polling works for MVP |
| Multi-tenant isolation | Adds significant schema and query complexity; single-tenant first |
| Webhook delivery for audit events | SIEM integration; implement when customer requests it |
| OAuth2/OIDC for dashboard users | Password auth is sufficient for internal tools; SSO when enterprise customers arrive |
| Horizontal scaling (multiple gateway replicas) | Single instance handles thousands of RPS; scale when metrics show need |
| Kubernetes deployment | Docker Compose is sufficient until scale demands K8s |
| Full-text search on audit logs | PostgreSQL full-text is adequate for MVP; add Elasticsearch/OpenSearch when log volume requires |
| AI-assisted policy suggestions | An AI model should NEVER be the sole authority; add as a suggestion tool only, with human approval required |

---

## M. Major Technical Risks and Mitigations

| Risk | Severity | Probability | Mitigation |
|------|----------|-------------|------------|
| **Gateway latency too high for synchronous agent calls** | High | Medium | Async FastAPI throughout; policy engine is pure Python (no I/O); measure P99 from Phase 3; optimize if needed |
| **Policy engine bugs allow unauthorized tool calls** | Critical | Medium | Pure function design means full unit test coverage; every decision logged; security invariant tests |
| **ABAC condition language is too complex to maintain** | Medium | Medium | Start with a limited set of operators (eq, in, not_in, gt, lt); avoid Turing-completeness; document clearly |
| **Approval TTL race condition (approved after expiry)** | High | Low | DB-level check on approval: if `expires_at < now()`, always DENY regardless of status field |
| **Sensitive data patterns produce false positives** | Medium | High | Configurable thresholds; patterns tested with known datasets; false positive → PENDING not DENY by default |
| **Agent API key leaked in logs or error messages** | Critical | Low | Key never logged (only hash); structured logging allowlist; linter rules ban logging request headers |
| **Alembic migration failure in production** | High | Medium | Test migrations on a production snapshot before deploying; never auto-migrate on startup |
| **Frontend session cookie stolen (XSS)** | High | Low | HttpOnly prevents JS access; Content Security Policy headers; input sanitization on all display fields |
| **PostgreSQL connection pool exhaustion under load** | Medium | Medium | Async SQLAlchemy with pool limits; health check monitors active connections |
| **Developer accidentally disables fail-closed behavior** | Critical | Medium | `test_gateway_invariants.py` is a required CI gate; code review checklist item |

---

## Key Design Decisions

| Decision | Alternative Considered | Why This Choice |
|----------|----------------------|-----------------|
| FastAPI over Django | Django REST Framework | Async-native, Pydantic integration, lower overhead for API-only service |
| Argon2id for password/key hashing | bcrypt | Argon2id is the current OWASP recommendation; memory-hard |
| Server-side sessions in Redis over JWT | Stateless JWT | Allows instant revocation (logout, suspension); JWTs cannot be invalidated before expiry |
| Append-only audit table | Soft-delete with timestamps | Tamper-evidence; even DB admin cannot silently modify past decisions |
| Policy engine as pure function | DB-integrated evaluation | Testability; determinism; no I/O side effects; can be parallelized |
| ABAC conditions as structured JSON | DSL string expressions | No parsing risk; no injection; Python-evaluated with explicit operators |
| Monorepo over separate repos | Separate frontend/backend repos | Easier cross-cutting changes; shared types; atomic commits |
| Two PostgreSQL users (app + migrator) | Single DB user | Least privilege; compromise of app user cannot destroy schema |
| Docker Compose over Kubernetes | K8s from day one | K8s adds significant operational burden before product/market fit |

---

## Assumptions

1. **Single-tenant MVP**: One organization runs one instance. Multi-tenancy is a future enterprise feature.
2. **AI agents are not browser-based**: They call the gateway from server-side SDKs, not from a browser. CORS is not needed on the gateway.
3. **Low-to-moderate tool-call volume for MVP**: ≤ 1,000 calls/minute. The architecture handles this without horizontal scaling.
4. **Approvers are online**: The approval workflow assumes a human reviewer monitors the dashboard. Async notification (email/Slack) is a future feature.
5. **TLS is terminated by the reverse proxy**: The application itself does not manage TLS certificates.
6. **Docker is available in the deployment environment**: Production deployment uses Docker Compose, not bare metal.
7. **Prompt injection scoring is heuristic, not authoritative**: The scorer raises risk signals; human-written policies make the final decision. No AI model is the sole enforcement authority.

---

*Document last updated: 2026-10-31. Next review: after Phase 3 completion.*
