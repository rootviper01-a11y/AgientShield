# Agent Registry

The registry stores agents, tool definitions and per-agent tool permissions in PostgreSQL.
Apply migrations with `alembic upgrade head` before starting the API.

## API operations

- `POST /api/v1/agents` registers an agent and returns its API key once. Only the key hash is persisted.
- `GET /api/v1/agents` and `GET /api/v1/agents/{id}` list and inspect the authenticated user's agents.
- `PATCH /api/v1/agents/{id}` updates the allowed name, description and metadata fields.
- `POST /api/v1/agents/{id}/suspend` and `/resume` require `agents:suspend` and produce audit events.
- `POST /api/v1/registry/tools` registers a validated Draft 7 JSON Schema tool definition.
- `PATCH /api/v1/registry/tools/{id}` updates a tool definition owned by the authenticated user.
- `GET /api/v1/registry/agents/{id}/tools` lists explicit tool grants.
- `PUT /api/v1/registry/agents/{id}/tools` replaces the agent's explicit tool allowlist. The caller needs agent update and tool read permissions.

Tool registration does not instantiate or execute a tool and does not create an agent permission.
An agent receives a tool grant only when an authorized user explicitly configures its allowlist.
The gateway must continue to check suspension, tool availability, agent ownership and the
`agent_tool_permissions` allowlist for every request.

Agent names are unique per owner. Tools created by a user can only be updated by that owner;
legacy tools with no owner remain shared read-only catalog entries. Administrative registry
mutations are written to the security event audit log without secret material.

## Tenant boundary

Migration `0004_organizations` adds an organization boundary. Existing users receive a private
workspace during migration; users created by an authorized administrator inherit that
administrator's organization. Registry reads and updates require both the relevant role
permission and a matching organization. Legacy records with no organization remain owner-scoped;
unowned legacy tools are a shared read-only catalog. There is not yet an organization invitation,
transfer or workspace-renaming interface.
