import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, eligibleHistory, appendAt, signingKeys, TestCA, HOUR } from "../helpers/log";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { buildRelease, verifyRelease, LEGACY_RELEASE_FORMAT } from "../../src/trust/release";
import { storeEvidence, dnsEvidence } from "../../src/services/evidence";

// Each CA's DNSSEC status in the release manifest (release format 3).

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

/** A successful DNS check of `domain` whose evidence records `status` (or none). */
async function check(ca: TestCA, domain: string, status?: string, hoursAgo = 1, weak_links?: unknown) {
  const doc = dnsEvidence({ success: true, domain, ...(status ? { dnssec: { status, ...(weak_links ? { weak_links } : {}) } } : {}) } as any,
                          ca.fingerprint_sha512);
  const hash = await storeEvidence(env, ca.id, doc);
  await appendAt(env, { caId: ca.id, checkType: "dns", target: domain, checkedAt: new Date(Date.now() - hoursAgo * HOUR),
                        details: `Verified [evidence sha256:${hash}]` });
}

const release = async () => {
  await createCheckpoint(env);
  const cp = db.raw.prepare("SELECT * FROM transparency_checkpoints ORDER BY id DESC").get() as any;
  return buildRelease(env, cp);
};

describe("DNSSEC status in releases", () => {
  it("is proven when every domain's latest check was proven", async () => {
    const ca = await insertCA(db, { dns: "example.com" });
    await eligibleHistory(env, ca);
    await check(ca, "example.com", "unsigned", 1.5);
    await check(ca, "example.com", "proven");          // the latest check counts
    await check(ca, "b.example", "proven");
    const r = await release();
    expect(r.manifest.release_format).toBe(LEGACY_RELEASE_FORMAT);
    expect(r.manifest.certificates[0].dnssec).toEqual({
      status: "proven", domains: [{ domain: "b.example", status: "proven" }, { domain: "example.com", status: "proven" }]
    });
    // Each domain's latest check is in the evidence, so the claim can be checked against it
    const dns = r.evidence[0].entries.filter(e => e.check_type === "dns").map(e => e.target);
    expect(dns.sort()).toEqual(["b.example", "example.com"]);
    expect((await verifyRelease(r, env.SIGNING_PUBLIC_KEY)).valid).toBe(true);
  });

  it("counts a weak domain as not proven, and carries every domain's weak links", async () => {
    const ca = await insertCA(db, { dns: "a.example" });
    await eligibleHistory(env, ca, new Date(), { domain: "example.com" });   // example.com: checks without evidence
    const tld = [{ zone: "example", problem: "ECDSA P-256 (alg 13)" }];
    const own = [{ zone: "b.example", problem: "ECDSA P-256 (alg 13)" }, ...tld];
    await check(ca, "a.example", "proven", 1, tld);      // a weak TLD: a warning only
    await check(ca, "b.example", "weak", 1, own);
    await check(ca, "c.example", "proven", 1, []);
    const { dnssec } = (await release()).manifest.certificates[0];
    expect(dnssec).toEqual({ status: "partial", domains: [
      { domain: "a.example", status: "proven", weak_links: tld }, { domain: "b.example", status: "weak", weak_links: own },
      { domain: "c.example", status: "proven" }, { domain: "example.com", status: "not recorded" }
    ] });
  });

  it("is partial when only some domains are proven, and says why for each", async () => {
    const ca = await insertCA(db, { dns: "a.example" });
    await eligibleHistory(env, ca, new Date(), { domain: "example.com" });   // example.com: checks without evidence
    await check(ca, "a.example", "proven");
    await check(ca, "b.example", "unsigned");
    await check(ca, "c.example");                        // evidence from before DNSSEC was recorded
    await appendAt(env, { caId: ca.id, checkType: "dns", target: "d.example", checkedAt: new Date(),
                          details: `Verified [evidence sha256:${"0".repeat(64)}]` });   // evidence that isn't stored
    const { dnssec } = (await release()).manifest.certificates[0];
    expect(dnssec).toEqual({ status: "partial", domains: [
      { domain: "a.example", status: "proven" }, { domain: "b.example", status: "unsigned" },
      { domain: "c.example", status: "not recorded" }, { domain: "d.example", status: "not recorded" },
      { domain: "example.com", status: "not recorded" }
    ] });
  });

  it("is none without proven domains, and unreadable evidence proves nothing", async () => {
    const ca = await insertCA(db, { dns: "a.example" });
    await eligibleHistory(env, ca, new Date(), { domain: "example.com" });
    await check(ca, "a.example", "proven");
    db.raw.exec("UPDATE verification_evidence SET content = '{not json'");
    expect((await release()).manifest.certificates[0].dnssec).toEqual({ status: "none", domains: [
      { domain: "a.example", status: "not recorded" }, { domain: "example.com", status: "not recorded" }
    ] });
  });
});
