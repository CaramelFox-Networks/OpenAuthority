import { describe, it, expect, vi, afterEach } from "vitest";
import { verifyRekorEntry } from "../../src/rekor/verify";

const UUID = "108e9186e8c5677a" + "a".repeat(64);
const HASH = "b".repeat(64);
const KEY = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtestkey";

function entry(hash: string, key = KEY) {
  const pem = `-----BEGIN PUBLIC KEY-----\n${key}\n-----END PUBLIC KEY-----\n`;
  return btoa(JSON.stringify({ spec: { data: { hash: { value: hash } }, signature: { publicKey: { content: btoa(pem) } } } }));
}

function stub(body: string | null, ok = true) {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok, status: ok ? 200 : 404, json: async () => ({ [UUID]: { body } }) }));
}

afterEach(() => vi.unstubAllGlobals());

describe("verifyRekorEntry", () => {
  it("verifies a matching entry signed with the log key", async () => {
    stub(entry(HASH));
    expect(await verifyRekorEntry(UUID, HASH, KEY)).toEqual({ valid: true });
  });

  it("detects a hash mismatch", async () => {
    stub(entry("c".repeat(64)));
    expect((await verifyRekorEntry(UUID, HASH)).error).toBe("Hash mismatch");
  });

  it("rejects an entry signed with another key", async () => {
    stub(entry(HASH, "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEotherkey"));
    expect((await verifyRekorEntry(UUID, HASH, KEY)).error).toMatch(/not signed with this log's key/);
  });

  it("handles a missing entry", async () => {
    stub(null, false);
    expect((await verifyRekorEntry(UUID, HASH)).valid).toBe(false);
  });

  it("handles fetch exceptions", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("network")));
    expect((await verifyRekorEntry(UUID, HASH)).valid).toBe(false);
  });

  it("rejects malformed input without calling Rekor", async () => {
    const f = vi.fn();
    vi.stubGlobal("fetch", f);
    expect((await verifyRekorEntry("../../admin", HASH)).error).toBe("Invalid Rekor UUID");
    expect((await verifyRekorEntry(UUID, "abc")).error).toBe("Invalid hash");
    expect(f).not.toHaveBeenCalled();
  });
});
