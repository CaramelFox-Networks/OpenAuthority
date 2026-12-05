import "reflect-metadata";
import { describe, it, expect, vi } from "vitest";

vi.mock("../../src/trust", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/trust")>()),
  getOrPublishLatestRelease: vi.fn(async () => { throw new Error("unexpected"); })
}));

import { getOrPublishLatestRelease, ReleaseUnavailableError } from "../../src/trust";
import { handleExport, handleReleaseSummary } from "../../src/routes/exports";

const summary = () => handleReleaseSummary({} as any, new Request("https://x/api/v2/release/summary"), {});

describe("export errors", () => {
  it("passes on an error that isn't 'release unavailable'", async () => {
    await expect(handleExport({} as any, "pem", {})).rejects.toThrow("unexpected");
    await expect(summary()).rejects.toThrow("unexpected");
  });

  it("answers 503 with Retry-After while the release is unavailable", async () => {
    vi.mocked(getOrPublishLatestRelease).mockRejectedValueOnce(new ReleaseUnavailableError("incomplete"));
    const res = await summary();
    expect(res.status).toBe(503);
    expect(res.headers.get("Retry-After")).toBe("300");
  });
});
