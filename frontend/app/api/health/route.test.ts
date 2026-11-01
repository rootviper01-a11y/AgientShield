import { describe, expect, it } from "vitest";
import { GET } from "./route";

describe("frontend health endpoint", () => {
  it("returns a non-cacheable service status", async () => {
    const response = GET();

    expect(response.status).toBe(200);
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(await response.json()).toEqual({
      status: "ok",
      service: "agentshield-frontend",
    });
  });
});
