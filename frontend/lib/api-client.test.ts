import { beforeEach, describe, expect, it, vi } from "vitest";

describe("API client CSRF lifecycle", () => {
  beforeEach(() => {
    vi.resetModules();
    vi.restoreAllMocks();
  });

  it("keeps the login token in memory and sends it on authenticated writes", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            data: { id: "user-1", email: "test@example.com", roles: [] },
            csrf_token: "csrf-secret",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ data: { id: "agent-1" } }), {
          status: 201,
          headers: { "Content-Type": "application/json" },
        }),
      );
    vi.stubGlobal("fetch", fetchMock);
    const { agents, auth } = await import("./api-client");

    await auth.login("test@example.com", "password");
    await agents.create({ name: "Example" });

    expect(fetchMock).toHaveBeenCalledTimes(2);
    const loginHeaders = new Headers(fetchMock.mock.calls[0][1]?.headers);
    const writeHeaders = new Headers(fetchMock.mock.calls[1][1]?.headers);
    expect(loginHeaders.has("X-CSRF-Token")).toBe(false);
    expect(writeHeaders.get("X-CSRF-Token")).toBe("csrf-secret");
    expect(fetchMock.mock.calls[0][1]?.credentials).toBe("include");
  });

  it("fetches a CSRF token for a write after a page reload", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ csrf_token: "fresh-csrf" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ data: [] }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    vi.stubGlobal("fetch", fetchMock);
    const { approvals } = await import("./api-client");

    await approvals.approve("approval-1");

    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(fetchMock.mock.calls[0][0]).toContain("/auth/csrf");
    expect(new Headers(fetchMock.mock.calls[1][1]?.headers).get("X-CSRF-Token")).toBe("fresh-csrf");
  });

   it("preserves pagination metadata and sends backend page_size parameter", async () => {
    const payload = {
      data: [{ id: "agent-1" }],
      meta: { page: 2, page_size: 1, total: 5 },
    };
    const fetchMock = vi.fn().mockResolvedValueOnce(
      new Response(JSON.stringify(payload), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const { agents } = await import("./api-client");

    const result = await agents.list({ page: 2, page_size: 1 });

    expect(result).toEqual({
      items: [{ id: "agent-1" }],
      total: 5,
      page: 2,
      limit: 1,
    });
    expect(String(fetchMock.mock.calls[0][0])).toContain("page=2");
    expect(String(fetchMock.mock.calls[0][0])).toContain("page_size=1");
  });

  it("preserves the one-time API key returned when creating an agent", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ csrf_token: "csrf-secret" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ data: { id: "agent-1", name: "Example" }, api_key: "ask_once" }),
          {
            status: 201,
            headers: { "Content-Type": "application/json" },
          },
        ),
      );
    vi.stubGlobal("fetch", fetchMock);
    const { agents } = await import("./api-client");

    const created = await agents.create({ name: "Example" });

    expect(created.id).toBe("agent-1");
    expect(created.api_key).toBe("ask_once");
  });

  it("preserves the one-time API key returned when rotating a key", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ csrf_token: "csrf-secret" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ data: { id: "agent-1" }, api_key: "ask_rotated" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    vi.stubGlobal("fetch", fetchMock);
    const { agents } = await import("./api-client");

    const rotated = await agents.rotateKey("agent-1");

    expect(rotated.api_key).toBe("ask_rotated");
  });

  it("sends an accountability reason when resuming an agent", async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ csrf_token: "csrf-secret" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ id: "agent-1", is_suspended: false }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      );
    vi.stubGlobal("fetch", fetchMock);
    const { agents } = await import("./api-client");

    await agents.resume("agent-1", "Incident resolved");

    expect(String(fetchMock.mock.calls[1][1]?.body)).toContain("Incident resolved");
  });
});
