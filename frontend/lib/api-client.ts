/**
 * Typed API client for AgentShield frontend.
 *
 * Design rules:
 * - All backend calls go through this client — never raw fetch() in components
 * - Session cookie is sent automatically (credentials: "include")
 * - CSRF token is retained in memory and included on mutating requests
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
  const headers = new Headers(options.headers);
  if (options.body !== undefined && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }

  // Include CSRF token on mutating requests
  const method = (options.method ?? "GET").toUpperCase();
  if (path !== "/auth/login" && ["POST", "PATCH", "PUT", "DELETE"].includes(method)) {
    if (!csrfToken) {
      csrfToken = await fetchCsrfToken();
    }
    headers.set("X-CSRF-Token", csrfToken);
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
    throw new ApiClientError(response.status, body.error ?? body);
  }

  // 204 No Content
  if (response.status === 204) {
    return undefined as T;
  }

  const data = await response.json();
  return (unwrapData ? (data.data ?? data) : data) as T;
}

/**
 * Fetch a paginated backend collection without unwrapping the envelope.
 *
 * Backend list endpoints return `{ data: [...], meta: { page, page_size, total } }`.
 * The generic `request` helper unwraps `data.data`, which would discard `meta`.
 */
async function requestPage<T>(
  path: string,
  params?: Record<string, string | number | undefined>,
): Promise<PaginatedResponse<T>> {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(params ?? {})) {
    if (value !== undefined && value !== "") {
      query.set(key, String(value));
    }
  }
  const qs = query.toString();
  return request<PaginatedResponse<T>>(`${path}${qs ? `?${qs}` : ""}`, {}, false);
}

async function fetchCsrfToken(): Promise<string> {
  const response = await fetch(`${API_BASE}/auth/csrf`, {
    credentials: "include",
    cache: "no-store",
  });
  if (!response.ok) {
    throw new ApiClientError(response.status, {
      code: "CSRF_TOKEN_UNAVAILABLE",
      message: "A security token could not be obtained.",
    });
  }
  const body = (await response.json()) as { csrf_token: string };
  return body.csrf_token;
}

type LoginResponse = { data: User; csrf_token: string };

// ---------------------------------------------------------------
// Auth
// ---------------------------------------------------------------
export const auth = {
  login: async (email: string, password: string): Promise<User> => {
    const response = await request<LoginResponse>(
      "/auth/login",
      {
        method: "POST",
        body: JSON.stringify({ email, password }),
      },
      false,
    );
    csrfToken = response.csrf_token;
    return response.data;
  },

  logout: async (): Promise<void> => {
    await request<void>("/auth/logout", { method: "POST" });
    csrfToken = null;
  },

  me: () => request<User>("/auth/me"),

  refresh: async (): Promise<User> => {
    const response = await request<LoginResponse>(
      "/auth/refresh",
      {
        method: "POST",
      },
      false,
    );
    csrfToken = response.csrf_token;
    return response.data;
  },
};

// ---------------------------------------------------------------
// Agents
// ---------------------------------------------------------------
export const agents = {
  list: (params?: { page?: number; page_size?: number }) =>
    requestPage<Agent>("/api/v1/agents", params),

  get: (id: string) => request<Agent>(`/api/v1/agents/${id}`),

  create: async (data: CreateAgentPayload): Promise<AgentWithKey> => {
    const response = await request<{ data: Agent; api_key: string }>(
      "/api/v1/agents",
      {
        method: "POST",
        body: JSON.stringify(data),
      },
      false,
    );
    return { ...response.data, api_key: response.api_key };
  },

  suspend: (id: string, reason: string) =>
    request<Agent>(`/api/v1/agents/${id}/suspend`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),

  resume: (id: string, reason: string) =>
    request<Agent>(`/api/v1/agents/${id}/resume`, {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),

  rotateKey: async (id: string): Promise<{ api_key: string }> => {
    const response = await request<{ data: Agent; api_key: string }>(
      `/api/v1/agents/${id}/rotate-key`,
      { method: "POST" },
      false,
    );
    return { api_key: response.api_key };
  },
};

// ---------------------------------------------------------------
// Approvals
// ---------------------------------------------------------------
export const approvals = {
  list: (params?: { page?: number; page_size?: number }) =>
    requestPage<ApprovalRequest>("/api/v1/approvals", params),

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
  list: (params?: AuditLogParams) =>
    requestPage<ToolCallEvent>("/api/v1/audit-log", {
      page: params?.page,
      page_size: params?.page_size,
      agent_id: params?.agent_id,
      decision: params?.decision,
      date_from: params?.date_from,
      date_to: params?.date_to,
    }),
};

// ---------------------------------------------------------------
// Shared types (mirrors backend Pydantic schemas)
// ---------------------------------------------------------------
export type User = {
  id: string;
  email: string;
  full_name: string | null;
  is_active?: boolean;
  roles: string[];
};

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

export type ApprovalRequest = {
  id: string;
  status: "PENDING" | "APPROVED" | "REJECTED" | "EXPIRED";
  requested_at: string;
  expires_at: string;
  tool_call_event_id: string;
  reviewed_by_id: string | null;
  reviewed_at: string | null;
  review_note: string | null;
};

export type ToolCallEvent = {
  id: string;
  created_at: string;
  agent_id: string;
  tool_id: string | null;
  tool_name_snapshot: string;
  decision: "ALLOW" | "DENY" | "PENDING_APPROVAL" | "EXPIRED";
  decision_reason: string | null;
  matched_policy_id: string | null;
  matched_policy_version_id: string | null;
  risk_score: number;
  risk_signals_json: Record<string, unknown>;
  arguments_hash: string;
  request_id: string | null;
  caller_ip: string | null;
};

export type PaginatedResponse<T> = {
  data: T[];
  meta: {
    page: number;
    page_size: number;
    total: number;
  };
};

export type AuditLogParams = {
  page?: number;
  page_size?: number;
  agent_id?: string;
  decision?: string;
  date_from?: string;
  date_to?: string;
};
