import { describe, expect, it, vi, afterEach } from "vitest";
import { api, formatDate } from "./api";

describe("frontend API client", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends the selected organisation and returns actual API JSON", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify([{ id: 3 }]), { status: 200 }));
    vi.stubGlobal("fetch", fetchMock);
    await expect(api<{ id: number }[]>("/assets", { organisationId: 3 })).resolves.toEqual([{ id: 3 }]);
    expect(fetchMock.mock.calls[0][0]).toBe("/api/backend/assets");
    expect(new Headers((fetchMock.mock.calls[0][1] as RequestInit).headers).get("X-Organisation-ID")).toBe("3");
  });

  it("surfaces API status and detail instead of returning empty data", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(new Response(JSON.stringify({ detail: "Access denied" }), { status: 403 })));
    await expect(api("/assets")).rejects.toMatchObject({ status: 403, message: "Access denied" });
  });

  it("formats invalid date values without throwing", () => {
    expect(formatDate("not-a-date")).toBe("not-a-date");
    expect(formatDate(null)).toBe("—");
  });
});
