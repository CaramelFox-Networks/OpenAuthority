import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, eligibleHistory, signingKeys, TestCA } from "../helpers/log";
import { V4_ALL } from "../helpers/certs";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { etagMatches } from "../../src/routes/exports";
import worker from "../../src/index";

// GET /api/v2/release/summary: a view of the same stored release as /api/export?format=json, without PEMs,
// evidence or signature, unfiltered, and cached by release id + contentHash.

let db: ReturnType<typeof createTestD1>;
let env: any;
let bounded: TestCA, open: TestCA, mail: TestCA, unproven: TestCA;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  bounded = await insertCA(db, { dns: "bounded.example", serial: "01" });                       // all IPs excluded
  open = await insertCA(db, { dns: "open.example", serial: "02", excluded: [V4_ALL] });          // IPv6 left open
  mail = await insertCA(db, { dns: "mail.example", serial: "03", permitted: [{ email: "mail.example" }] });
  for (const ca of [bounded, open, mail]) await eligibleHistory(env, ca);
  // Active in the database, but its probation isn't over in the log: the release leaves it out
  unproven = await insertCA(db, { dns: "unproven.example", serial: "04", status: "active" });
  await eligibleHistory(env, unproven, new Date(), { checks: 3 });
  await createCheckpoint(env);
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const call = (path: string, headers: Record<string, string> = {}) =>
  worker.fetch(new Request(`https://openauthority.dev${path}`, { headers }), env);
const json = async (path: string) => (await call(path)).json() as Promise<any>;

describe("release summary", () => {
  it("names the same release, contentHash and CAs as export?format=json", async () => {
    const res = await call("/api/v2/release/summary");
    expect(res.status).toBe(200);
    expect(res.headers.get("Content-Type")).toBe("application/json");
    const summary = await res.json() as any;
    const exp = await json("/api/v2/export?format=json");
    const m = exp.release.manifest;

    expect(summary.release).toEqual({
      id: exp.release.id,
      release_format: m.release_format,
      generatedAt: m.generatedAt,
      contentHash: m.contentHash,
      checkpoint: { id: m.checkpoint.id, treeSize: m.checkpoint.tree_size }
    });
    expect(res.headers.get("X-Release-Id")).toBe(String(exp.release.id));
    expect(res.headers.get("X-Content-Hash")).toBe(m.contentHash);

    // Every CA in the signed release, in the manifest's order, with the manifest's values
    expect(summary.certificates).toEqual(m.certificates.map((c: any) => ({
      ca_id: c.ca_id, fingerprint_sha256: c.fingerprint_sha256, subject: c.subject,
      ip_scope: c.ip_scope, trust_purposes: c.trust_purposes, dnssec: { status: c.dnssec.status, domains: c.dnssec.domains }
    })));
    expect(summary.certificates.map((c: any) => c.ca_id).sort()).toEqual([bounded.id, open.id, mail.id].sort());

    // ...which is exactly the unfiltered export, even though the default export leaves out the open CA
    const all = await json("/api/v2/export?format=json&ip_scope=any");
    expect(summary.certificates.map((c: any) => c.fingerprint_sha256).sort())
      .toEqual(all.certificates.map((c: any) => c.fingerprint_sha256).sort());
    expect(exp.certificates.map((c: any) => c.fingerprint_sha256)).not.toContain(open.fingerprint_sha256);
    expect(summary.certificates.find((c: any) => c.ca_id === open.id).ip_scope).toBe("unconstrained");

    // Every active CA the release left out, with the release's reason
    expect(summary.excluded).toEqual(exp._meta.excluded.map((e: any) => ({ ca_id: e.ca_id, reason: e.reason })));
    expect(summary.excluded.map((e: any) => e.ca_id)).toEqual([unproven.id]);
    expect(summary.excluded[0].reason).toMatch(/\S/);
  });

  it("carries no PEMs, evidence or signature", async () => {
    const text = await (await call("/api/v2/release/summary")).text();
    for (const absent of ["BEGIN CERTIFICATE", "pem", "evidence", "signature", "manifestSha256", "inclusion_proof"]) {
      expect(text, absent).not.toContain(absent);
    }
  });

  it("ignores export filters", async () => {
    const plain = await json("/api/v2/release/summary");
    for (const q of ["ip_scope=bounded", "dnssec=proven", "purpose=email", "ip_scope=nonsense"]) {
      expect(await json(`/api/v2/release/summary?${q}`), q).toEqual(plain);
    }
  });

  it("is cached by release id and contentHash, and answers If-None-Match with 304", async () => {
    const first = await call("/api/v2/release/summary");
    const { release } = await first.json() as any;
    const etag = first.headers.get("ETag")!;
    expect(etag).toBe(`"release-${release.id}-${release.contentHash}"`);
    expect(first.headers.get("Cache-Control")).toBe("public, max-age=60");

    for (const inm of [etag, `W/${etag}`, `"something-else", ${etag}`, "*"]) {
      const res = await call("/api/v2/release/summary", { "If-None-Match": inm });
      expect(res.status, inm).toBe(304);
      expect(await res.text()).toBe("");
      expect(res.headers.get("ETag")).toBe(etag);
      expect(res.headers.get("Cache-Control")).toBe("public, max-age=60");
      expect(res.headers.get("OpenAuthority-API-Version")).toBe("2");
    }
    expect((await call("/api/v2/release/summary", { "If-None-Match": '"release-0-x"' })).status).toBe(200);

    // A new checkpoint brings a new release, and a new ETag
    await eligibleHistory(env, unproven, new Date(), { checks: 28, addedDaysAgo: 20 });
    await createCheckpoint(env);
    const next = await call("/api/v2/release/summary", { "If-None-Match": etag });
    expect(next.status).toBe(200);
    const body = await next.json() as any;
    expect(body.release.id).toBeGreaterThan(release.id);
    expect(next.headers.get("ETag")).toBe(`"release-${body.release.id}-${body.release.contentHash}"`);
    expect(next.headers.get("ETag")).not.toBe(etag);
  });

  it("is also served unversioned, like the other v2 endpoints", async () => {
    expect(await json("/api/release/summary")).toEqual(await json("/api/v2/release/summary"));
  });

  it("answers 503 before any release can be published", async () => {
    db = createTestD1();
    env = { DB: db, ...(await signingKeys()) };
    const res = await call("/api/v2/release/summary");
    expect(res.status).toBe(503);
    expect((await res.json() as any).error).toMatch(/No trust store release/);
  });

  it("publishes its schema under both names", async () => {
    const a = await json("/api/v2/schemas/release-summary.json");
    expect(a.$id).toBe("https://openauthority.dev/api/v2/schemas/release-summary.schema.json");
    expect(await json("/api/v2/schemas/release-summary.schema.json")).toEqual(a);
    expect((await call("/api/v2/schemas/nope.json")).status).toBe(404);
  });
});

describe("etagMatches", () => {
  it("compares weakly and accepts lists and *", () => {
    expect(etagMatches(null, '"a"')).toBe(false);
    expect(etagMatches("", '"a"')).toBe(false);
    expect(etagMatches('"a"', '"a"')).toBe(true);
    expect(etagMatches('W/"a"', '"a"')).toBe(true);
    expect(etagMatches(' "b" , "a" ', '"a"')).toBe(true);
    expect(etagMatches('"b"', '"a"')).toBe(false);
    expect(etagMatches("*", '"a"')).toBe(true);
  });
});
