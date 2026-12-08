import { describe, expect, it, vi } from "vitest";
import { LruCache } from "../../src/utils/lru";
import { certificateProfile, clearCertificateCaches, parseCertificate } from "../../src/certificate";
import { makeCA } from "../helpers/certs";

describe("LruCache", () => {
  it("computes once per key and evicts the least recently used", () => {
    const cache = new LruCache<number>(2);
    const make = vi.fn((n: number) => () => n);
    expect(cache.get("a", make(1))).toBe(1);
    expect(cache.get("b", make(2))).toBe(2);
    expect(cache.get("a", make(99))).toBe(1); // hit, now most recent
    cache.get("c", make(3)); // evicts b
    expect(cache.size).toBe(2);
    expect(cache.get("b", make(4))).toBe(4); // recomputed
    expect(cache.get("a", make(5))).toBe(5); // a was evicted by b
    cache.clear();
    expect(cache.size).toBe(0);
  });
});

describe("certificate parse caches", () => {
  it("hand out copies, so a caller can't change what the next caller sees", async () => {
    const pem = await makeCA([{ dns: "example.com" }], []);
    clearCertificateCaches();
    const first = await parseCertificate(pem);
    (first as unknown as Record<string, unknown>).subject = "changed";
    const second = await parseCertificate(pem);
    expect(second.subject).not.toBe("changed");
    const p1 = certificateProfile(pem) as Record<string, unknown>;
    p1.mutated = true;
    expect((certificateProfile(pem) as Record<string, unknown>).mutated).toBeUndefined();
    clearCertificateCaches();
  });
});
