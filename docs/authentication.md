# AgentShield Authentication Configuration

AgentShield uses local password authentication with Argon2id password hashes,
opaque random session tokens, and Redis-backed server-side sessions. The browser
receives the session only in the `agentshield_session` cookie. JavaScript must
not copy it into local storage or expose it to application code. The CSRF token
is returned separately and should be kept in memory and sent as
`X-CSRF-Token` on every state-changing request.
Sessions use the approved sliding idle lifetime: authenticated activity refreshes
the Redis TTL and cookie expiry. Refresh rotates the opaque session token, and
logout or password change revokes the active session immediately (password
changes invalidate all sessions for that user).

## Production settings

Set these values through the deployment secret/configuration manager:

| Setting | Production requirement |
| --- | --- |
| `ENVIRONMENT` | `production`; this turns on the cookie `Secure` attribute and disables interactive API docs. |
| `SECRET_KEY` | Random value with at least 32 characters, required by application configuration. The current opaque Redis session tokens are generated independently and are not derived from this value. |
| `DATABASE_URL` | PostgreSQL connection for the least-privilege runtime user. Require TLS in the database connection and network configuration. |
| `DATABASE_URL_SYNC` | Separate migrator connection used only for Alembic and one-time bootstrap. Do not give it to the API runtime. |
| `REDIS_URL` | Private Redis endpoint with authentication and TLS (`rediss://`) where supported. Redis contains live sessions and rate counters. |
| `ALLOWED_ORIGINS` | Exact HTTPS dashboard origins; do not use wildcard origins with credentialed requests. |
| `SESSION_TTL_SECONDS` | Sliding inactivity timeout for a standard user session. Default: 8 hours. |
| `ADMIN_SESSION_TTL_SECONDS` | Sliding inactivity timeout for the bootstrapped `super_admin` session. Default: 4 hours. |
| `RATE_LIMIT_LOGIN_PER_MINUTE` | Per-source login attempt limit. Set based on the deployment gateway and monitoring plan. |

Terminate HTTPS only at a trusted reverse proxy, and configure it to reject
cleartext external traffic, preserve the original client address safely, and
avoid logging cookies, authorization headers, passwords, or request bodies.
Restrict Redis and PostgreSQL to the application network. Use separate runtime
and migrator database credentials; the runtime identity should have no DDL
rights, and the security-event table should retain its append-only grants and
triggers from the database setup.

The first administrator is created interactively after migrations with
`uv run python ../scripts/create_admin.py admin@example.com`. The script refuses
to bootstrap if a super administrator already exists and never accepts the
password as a command-line argument. User and role mutations require server-side
permissions and are audit logged. Do not accept role assignments from ordinary
user creation or profile-update requests.
An operator cannot edit the permission grants of a role currently assigned to
their own account; permission changes to that role are recorded as blocked
privilege changes. Role administrators must use a separate role they do not
hold to change their own effective permissions.

## Current limitations

The current API provides permission-gated user and role administration, but has
no password recovery, MFA, OIDC/SSO, or account lockout workflow. The
`super_admin` role is reserved for the one-time bootstrap and cannot be granted
or edited through the API. Session storage and authorization have not been
penetration tested or independently reviewed. Production security also depends
on TLS, secret storage, database grants, Redis access controls, reverse-proxy
logging, monitoring, and deployment configuration being verified for the target
environment. A successful login test alone is not a production security
assessment.
