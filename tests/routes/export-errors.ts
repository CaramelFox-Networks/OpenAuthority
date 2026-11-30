import "reflect-metadata";
import { describe, it, expect, vi } from "vitest";

vi.mock("../../src/trust", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../src/trust")>()),
  getOrPublishLatestRelease: vi.fn(async () => { throw new Error("unexpected"); })
}));

import { handleExport } from "../../src/routes/exports";

describe("export errors", () => {
  it("passes on an error that isn't 'release unavailable'", async () => {
    await expect(handleExport({} as any, "pem", {})).rejects.toThrow("unexpected");
  });
});
