import { describe, it, expect, vi, afterEach } from "vitest";
import { createTestD1 } from "./helpers/d1";
import { appendAt, insertCA, signingKeys } from "./helpers/log";
import { createCheckpoint } from "../src/merkle/checkpoints";

// tests/helpers/no-network.ts: no test reaches a real server.

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe("the test network", () => {
  it("refuses every request", async () => {
    await expect(fetch("https://rekor.sigstore.dev/api/v1/log/entries")).rejects.toThrow(
      "network disabled in tests: https://rekor.sigstore.dev/api/v1/log/entries");
    await expect(fetch(new URL("https://freetsa.org/tsr"))).rejects.toThrow(/network disabled/);
    await expect(fetch(new Request("https://example.com/"))).rejects.toThrow(/network disabled/);
  });

  it("is what a test's own stub gives way to", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => new Response("stubbed")));
    expect(await (await fetch("https://example.com/")).text()).toBe("stubbed");
    vi.unstubAllGlobals();
    await expect(fetch("https://example.com/")).rejects.toThrow(/network disabled/);
  });

  it("leaves a checkpoint unanchored rather than submitting it to Rekor", async () => {
    for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
    const db = createTestD1();
    const env = { DB: db, ...(await signingKeys()) } as any;
    const ca = await insertCA(db);
    await appendAt(env, { caId: ca.id, checkType: "dns", target: "example.com", details: "Verified", checkedAt: new Date() });
    await createCheckpoint(env);
    expect(db.raw.prepare("SELECT rekor_entry_uuid FROM transparency_checkpoints").get()).toEqual({ rekor_entry_uuid: null });
  });
});
