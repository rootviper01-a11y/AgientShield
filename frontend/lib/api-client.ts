/**
 * Typed API client for AgentShield frontend.
 *
 * Design rules:
 * - All backend calls go through this client — never raw fetch() in components
 * - Session cookie is sent automatically (credentials: "include")
 * - CSRF token is obtained from the authenticated backend and sent on mutations
 * - Errors are typed and never expose internal backend details to UI state
 * - No security decisions are made in this file — it only fetches data
 */

const API_BASE = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";
let csrfToken: string | null = null;

export type ApiError = {
  code: string;
  message: string;
};

export class ApiClientError extends Error {
  constructor(
    public readonly status: number,
    public readonly error: ApiError,
  ) {
    super(error.message);
    this.name = "ApiClientError";
  }
}

async function request<T>(path: string, options: RequestInit = {}, unwrapData = true): Promise<T> {
  const url = `${API_BASE}${path}`;

  const headers: HeadersInit = {
    "Content-Type": "application/json",
    ...options.headers,
  };

  // Include CSRF token on mutating requests
  const method = (options.method ?? "GET").toUpperCase();
  if (["POST", "PATCH", "PUT", "DELETE"].includes(method)) {
    if (path !== "/auth/login") {
      if (!csrfToken) {
        const csrfResponse = await fetch(`${API_BASE}/auth/csrf`, {
          credentials: "include",
          cache: "no-store",
        });
        if (!csrfResponse.ok) {
          throw new ApiClientError(csrfResponse.status, {
            code: "CSRF_TOKEN_UNAVAILABLE",
            message: "Unable to validate this request. Please sign in again.",
          });
        }
        const csrfBody = await csrfResponse.json();
        if (typeof csrfBody.csrf_token !== "string" || csrfBody.csrf_token.length === 0) {
          throw new ApiClientError(csrfResponse.status, {
            code: "CSRF_TOKEN_UNAVAILABLE",
            message: "Unable to validate this request. Please sign in again.",
          });
        }
        csrfToken = csrfBody.csrf_token;
      }
      const token = csrfToken;
      if (!token) {
        throw new ApiClientError(401, {
          code: "CSRF_TOKEN_UNAVAILABLE",
          message: "Unable to validate this request. Please sign in again.",
        });
      }
      (headers as Record<string, string>)["X-CSRF-Token"] = token;
    }
  }

  const response = await fetch(url, {
    ...options,
    headers,
    credentials: "include", // Send session cookie
  });

  if (!response.ok) {
    const body = await response.json().catch(() => ({
      error: { code: "UNKNOWN_ERROR", message: "An unexpected error occurred." },
    }));
    const apiError = body.error ?? body;
    if (response.status === 401 && path !== "/auth/login" && typeof window !== "undefined") {
      csrfToken = null;
      window.location.assign("/login?reason=expired");
    }
    throw new ApiClientError(response.status, apiError);
  }

  // 204 No Content
  if (response.status === 204) {
    return undefined as T;
  }

  const data = await response.json();
  if (typeof data.csrf_token === "string") {
    csrfToken = data.csrf_token;
  }
  return (unwrapData ? (data.data ?? data) : data) as T;
}

// ---------------------------------------------------------------
// Auth
// ---------------------------------------------------------------
export const auth = {
  login: (email: string, password: string) =>
    request<User>("/auth/login", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    }),

  logout: () => request<void>("/auth/logout", { method: "POST" }),

  me: () => request<User>("/auth/me"),

  permissions: () => request<PermissionGrant[]>("/api/v1/me/permissions"),

  changePassword: (current_password: string, new_password: string) =>
    request<void>("/auth/change-password", {
      method: "POST",
      body: JSON.stringify({ current_password, new_password }),
    }),
};

// ---------------------------------------------------------------
// Agents
// ---------------------------------------------------------------
export const agents = {
  list: (params?: PageParams) => {
    const query = new URLSearchParams();
    if (params?.page) query.set("page", String(params.page));
    if (params?.page_size) query.set("page_size", String(params.page_size));
    if (params?.search) query.set("search", params.search);
    const qs = query.toString();
    return request<{ data: Agent[]; meta: { page: number; page_size: number; total: number } }>(
      `/api/v1/agents${qs ? `?${qs}` : ""}`,
      {},
      false,
    ).then(({ data, meta }) => ({
      items: data,
      total: meta.total,
      page: meta.page,
      limit: meta.page_size,
    }));
  },

  get: (id: string) => request<Agent>(`/api/v1/agents/${id}`),

  update: (id: string, data: Partial<Pick<Agent, "name" | "description" | "metadata">>) =>
    request<Agent>(`/api/v1/agents/${id}`, { method: "PATCH", body: JSON.stringify(data) }),

  registeredTools: (id: string) =>
    request<{ data: (ToolRecord & { is_allowed: boolean })[] }>(
      `/api/v1/registry/agents/${id}/tools`,
      {},
      false,
    ).then((result) => result.data),

  configureTools: (id: string, tool_ids: string[]) =>
    request<{ data: string[] }>(
      `/api/v1/registry/agents/${id}/tools`,
      {
        method: "PUT",
        body: JSON.stringify({ tool_ids }),
      },
      false,
    ),

  create: async (data: CreateAgentPayload) => {
    const result = await request<{ data: Agent; api_key: string }>(
      "/api/v1/agents",
      {
        method: "POST",
        body: JSON.stringify(data),
      },
      false,
    );
    return { ...result.data, api_key: result.api_key };
  },

  suspend: (id: string, reason: string) =>
    request<Agent>(`/api/v1/agents/${id}/suspend`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),

  resume: (id: string, reason = "Agent resumed") =>
  request<Agent>(`/api/v1/agents/${id}/resume`, {
    method: "POST",
    body: JSON.stringify({ reason }),
  }),

  rotateKey: async (id: string) => {
    const result = await request<{ data: Agent; api_key: string }>(
      `/api/v1/agents/${id}/rotate-key`,
      {
        method: "POST",
      },
      false,
    );
    return { api_key: result.api_key };
  },
};

// ---------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------
export const approvals = {
  list: (params?: PageParams) =>
    request<PageResponse<ApprovalRequest>>(`/api/v1/approvals${queryString(params)}`, {}, false),

  approve: (id: string, note?: string) =>
    request<ApprovalRequest>(`/api/v1/approvals/${id}/approve`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),

  reject: (id: string, note: string) =>
    request<ApprovalRequest>(`/api/v1/approvals/${id}/reject`, {
      method: "POST",
      body: JSON.stringify({ note }),
    }),
};

// ---------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------
export const auditLog = {
  list: (params?: AuditLogParams) => {
    const qs = queryString(params);
    return request<PageResponse<AuditEntry>>(`/api/v1/audit-log${qs}`, {}, false);
  },
};

export const tools = {
  list: (params?: PageParams) =>
    request<PageResponse<ToolRecord>>(`/api/v1/tools${queryString(params)}`, {}, false),
  create: (data: CreateToolPayload) =>
    request<ToolRecord>(
      "/api/v1/registry/tools",
      { method: "POST", body: JSON.stringify(data) },
      false,
    ),
  update: (id: string, data: Partial<Pick<ToolRecord, "description" | "schema_json">>) =>
    request<ToolRecord>(
      `/api/v1/registry/tools/${id}`,
      { method: "PATCH", body: JSON.stringify(data) },
      false,
    ),
};

export const policies = {
  list: (params?: PageParams) =>
    request<PageResponse<PolicyRecord>>(`/api/v1/policies${queryString(params)}`, {}, false),
};

export const authorizationEvents = {
  list: (params?: AuditLogParams) =>
    request<PageResponse<ToolCallEvent>>(
      `/api/v1/authorization-events${queryString(params)}`,
      {},
      false,
    ),
};

export const threatSignals = {
  list: (params?: PageParams) =>
    request<PageResponse<SecurityEvent>>(`/api/v1/threat-signals${queryString(params)}`, {}, false),
};

// ---------------------------------------------------------------
// GitHub integration (installation management; no tokens reach the browser)
// ---------------------------------------------------------------
export const github = {
  status: () => request<GithubStatus>("/api/v1/github/status"),

  seedCatalog: () =>
    request<GithubCatalogSeed>("/api/v1/github/catalog", { method: "POST" }),

  connect: () =>
    request<GithubConnect>("/api/v1/github/installations/connect", { method: "POST" }),

  listInstallations: () => request<GithubInstallation[]>("/api/v1/github/installations"),

  repositories: (installationId: string) =>
    request<GithubRepository[]>(`/api/v1/github/installations/${installationId}/repositories`),

  sync: (installationId: string) =>
    request<GithubSync>(`/api/v1/github/installations/${installationId}/sync`, { method: "POST" }),

  suspend: (installationId: string) =>
    request<GithubInstallation>(`/api/v1/github/installations/${installationId}/suspend`, {
      method: "POST",
    }),

  resume: (installationId: string) =>
    request<GithubInstallation>(`/api/v1/github/installations/${installationId}/resume`, {
      method: "POST",
    }),

  disconnect: (installationId: string) =>
    request<GithubInstallation>(`/api/v1/github/installations/${installationId}`, {
      method: "DELETE",
    }),
};

function queryString(params?: Record<string, string | number | undefined>): string {
  if (!params) return "";
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") query.set(key, String(value));
  }
  const value = query.toString();
  return value ? `?${value}` : "";
}

// ---------------------------------------------------------------
// Shared types (mirrors backend Pydantic schemas)
// ---------------------------------------------------------------
export type User = {
  id: string;
  email: string;
  full_name: string | null;
  is_active: boolean;
  roles: string[];
};

export type PermissionGrant = [resource: string, permission: string];

export type Agent = {
  id: string;
  name: string;
  description: string | null;
  is_active: boolean;
  is_suspended: boolean;
  suspension_reason: string | null;
  metadata: Record<string, unknown>;
  created_at: string;
  updated_at: string;
};

export type AgentWithKey = Agent & {
  api_key: string; // Returned ONCE on creation — display and discard
};

export type CreateAgentPayload = {
  name: string;
  description?: string;
};

export type CreateToolPayload = {
  name: string;
  description?: string;
  schema_json: Record<string, unknown>;
};

export type ApprovalRequest = {
  id: string;
  status: "PENDING" | "APPROVED" | "REJECTED" | "EXPIRED";
  requested_at: string;
  expires_at: string;
  tool_call_event_id: string;
  reviewed_by_id: string | null;
  reviewed_at: string | null;
  review_note: string | null;
  agent_id: string;
  agent_name: string;
  tool_name: string;
  decision_reason: string | null;
  risk_score: number;
};

export type ToolCallEvent = {
  id: string;
  agent_id: string;
  tool_name_snapshot: string;
  decision: "ALLOW" | "DENY" | "PENDING_APPROVAL" | "EXPIRED";
  decision_reason: string | null;
  risk_score: number;
  created_at: string;
};

export type PageResponse<T> = {
  data: T[];
  meta: { page: number; page_size: number; total: number };
};
export type PageParams = { page?: number; page_size?: number; search?: string };

export type AuditLogParams = {
  page?: number;
  page_size?: number;
  agent_id?: string;
  decision?: string;
  severity?: string;
  search?: string;
  date_from?: string;
  date_to?: string;
};

export type ToolRecord = {
  id: string;
  name: string;
  description: string | null;
  schema_json: Record<string, unknown>;
  is_active: boolean;
  owner_id?: string | null;
  can_update?: boolean;
};
export type PolicyRecord = {
  id: string;
  name: string;
  description: string | null;
  type: "RBAC" | "ABAC";
  effect: "ALLOW" | "DENY" | "PENDING_APPROVAL";
  priority: number;
  conditions_json: Record<string, unknown> | null;
  role_id: number | null;
  tool_id: string | null;
  agent_id: string | null;
  is_active: boolean;
  created_at: string;
  updated_at: string;
};
export type SecurityEvent = {
  id: string;
  occurred_at: string;
  event_type: string;
  severity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  agent_id: string | null;
  actor_user_id: string | null;
  request_id: string | null;
  metadata_json: Record<string, unknown>;
};
export type AuditEntry = {
  id: string;
  occurred_at: string;
  kind: "AUTHORIZATION" | "SECURITY";
  event_type: string;
  severity: string;
  decision: ToolCallEvent["decision"] | null;
  agent_id: string | null;
  actor_user_id: string | null;
  tool_name: string | null;
  reason: string | null;
  risk_score: number | null;
  request_id: string | null;
};

export type GithubStatus = {
  configured: boolean;
  app_slug: string | null;
  callback_configured: boolean;
  webhook_secret_configured: boolean;
  user_oauth_configured: boolean;
};

export type GithubCatalogSeed = {
  tools_created: number;
  policies_created: number;
  catalog_size: number;
};

export type GithubConnect = {
  install_url: string;
  state: string;
  expires_in: number;
};

export type GithubInstallation = {
  id: string;
  installation_id: number;
  account_login: string;
  account_type: string;
  repository_selection: string;
  status: "ACTIVE" | "SUSPENDED" | "REVOKED";
  permissions: Record<string, string>;
  app_id: string | null;
  repository_count: number;
  github_user_id: number | null;
  ownership_verified: boolean;
  ownership_verified_at: string | null;
  verification_method: string | null;
  created_at: string;
  updated_at: string;
};

export type GithubRepository = {
  id: string;
  github_repo_id: number;
  full_name: string;
  owner: string;
  name: string;
  private: boolean;
  default_branch: string | null;
  is_active: boolean;
};

export type GithubSync = {
  installation_id: number;
  discovered: number;
  added: number;
  deactivated: number;
  total_active: number;
};
