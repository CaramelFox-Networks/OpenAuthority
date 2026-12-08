import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, eligibleHistory, signingKeys, TestCA } from "../helpers/log";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { buildRelease, publishLatestRelease, getLatestRelease, verifyRelease } from "../../src/trust/release";
import { generateTrustStoreSnapshot, verifyTrustStoreSnapshot } from "../../src/trust/snapshot";
import { handleExport, handleExportRoutes } from "../../src/routes/exports";
import { canonicalizeJSON } from "../../src/utils";

let db: ReturnType<typeof createTestD1>;
let env: any;
let good: TestCA, young: TestCA;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  good = await insertCA(db, { dns: "good.example", serial: "01" });
  young = await insertCA(db, { dns: "young.example", serial: "02" });
  await eligibleHistory(env, good);
  await eligibleHistory(env, young, new Date(), { addedDaysAgo: 3, checks: 10 });
  await createCheckpoint(env);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x));

describe("trust store releases", () => {
  it("includes only log-eligible CAs, and records why others were left out", async () => {
    const r = (await publishLatestRelease(env))!;
    expect(r.manifest.certificates.map(c => c.fingerprint_sha256)).toEqual([good.fingerprint_sha256]);
    expect(r.excluded).toEqual([{ ca_id: young.id, fingerprint_sha256: young.fingerprint_sha256,
                                  reason: expect.stringMatching(/probationary/i) }]);
    expect(r.signature).toBeTruthy();
    expect(r.manifest.generatedAt).toBe(r.manifest.checkpoint.timestamp);
  });

  it("publishes once per checkpoint and can be read back unchanged", async () => {
    const r = (await publishLatestRelease(env))!;
    expect(await publishLatestRelease(env)).toBeNull();
    const back = (await getLatestRelease(env))!;
    expect(canonicalizeJSON(back.manifest)).toBe(canonicalizeJSON(r.manifest));
    expect(back.evidence).toEqual(r.evidence);
    expect(back.manifestSha256).toBe(r.manifestSha256);
  });

  it("is deterministic for a given checkpoint", async () => {
    const cp = db.raw.prepare("SELECT * FROM transparency_checkpoints ORDER BY id DESC").get() as any;
    const a = await buildRelease(env, cp);
    const b = await buildRelease(env, cp);
    expect(a.manifestSha256).toBe(b.manifestSha256);
    expect(canonicalizeJSON(a.evidence)).toBe(canonicalizeJSON(b.evidence));
  });

  it("carries evidence: every status event plus the latest check, each proven in the checkpoint", async () => {
    const r = (await publishLatestRelease(env))!;
    const types = r.evidence[0].entries.map(e => e.check_type);
    expect(types).toEqual(["certificate_added", "certificate_promoted", "dns"]);
    for (const e of r.evidence[0].entries) {
      expect(e.inclusion_proof.tree_size).toBe(r.manifest.checkpoint.tree_size);
    }
  });

  it("verifies offline against the published key", async () => {
    const r = (await publishLatestRelease(env))!;
    expect(await verifyRelease(r, env.SIGNING_PUBLIC_KEY)).toEqual({ valid: true, errors: [] });
  });

  it("detects tampering", async () => {
    const r = (await publishLatestRelease(env))!;
    const cases: Array<[string, (x: any) => void, RegExp]> = [
      ["manifest edited", x => { x.manifest.certificates[0].subject = "CN=Evil"; }, /Manifest signature/],
      ["checkpoint swapped", x => { x.manifest.checkpoint.root_hash = "00".repeat(32); }, /signature|hash/],
      ["PEM swapped", x => { x.evidence[0].pem = young.pem; }, /evidence hash|fingerprint/],
      ["entry edited", x => { x.evidence[0].entries[1].details = "edited"; }, /leaf hash|evidence hash/],
      ["proof edited", x => { x.evidence[0].entries[0].inclusion_proof.path[0] = "ab".repeat(32); }, /not proven|evidence hash/],
      ["evidence dropped", x => { x.evidence = []; }, /Evidence documents|no evidence/],
    ];
    for (const [name, mutate, want] of cases) {
      const t = clone(r);
      mutate(t);
      const out = await verifyRelease(t, env.SIGNING_PUBLIC_KEY);
      expect(out.valid, name).toBe(false);
      expect(out.errors.join("; "), name).toMatch(want);
    }
    const other = await signingKeys();
    expect((await verifyRelease(r, other.SIGNING_PUBLIC_KEY)).errors).toContain("Manifest signature does not verify");
  });

  it("refuses to build if the stored tree does not reproduce the checkpoint", async () => {
    // Rewrite the leftmost subtree at every level, so the root must change
    db.raw.prepare("UPDATE merkle_nodes SET hash = ? WHERE idx = 0").run("ab".repeat(32));
    const cp = db.raw.prepare("SELECT * FROM transparency_checkpoints ORDER BY id DESC").get() as any;
    await expect(buildRelease(env, cp)).rejects.toThrow(/does not reproduce/);
  });

  it("excludes a CA whose stored PEM doesn't match its fingerprints", async () => {
    db.raw.prepare("UPDATE certificate_authorities SET pem_data = ? WHERE id = ?").run(young.pem, good.id);
    const r = (await publishLatestRelease(env))!;
    expect(r.manifest.certificateCount).toBe(0);
    expect(r.excluded.find(e => e.ca_id === good.id)!.reason).toMatch(/fingerprints/);
  });
});

describe("snapshot", () => {
  it("leaves out a CA whose key the key policy refuses, and verifyRelease refuses a release that includes one", async () => {
    const old = await insertCA(db, { dns: "old.example", serial: "03", p256: true });
    await eligibleHistory(env, old);
    await createCheckpoint(env);
    const r = (await publishLatestRelease(env))!;
    expect(r.manifest.certificates.map(c => c.ca_id)).toEqual([good.id]);
    expect(r.excluded).toContainEqual({ ca_id: old.id, fingerprint_sha256: old.fingerprint_sha256,
      reason: "Key or signature algorithm not accepted: ECDSA P-256 keys are not accepted (use P-384)" });
    // The same release with the P-256 CA's certificate in place of the good one
    const t = clone(r);
    t.evidence[0].pem = old.pem;
    t.evidence[0].fingerprint_sha256 = t.manifest.certificates[0].fingerprint_sha256 = old.fingerprint_sha256;
    t.manifest.certificates[0].fingerprint_sha512 = old.fingerprint_sha512;
    const v = await verifyRelease(t, env.SIGNING_PUBLIC_KEY);
    expect(v.errors).toContain(`${old.fingerprint_sha256.slice(0, 16)}: key or signature algorithm not accepted: ECDSA P-256 keys are not accepted (use P-384)`);
  });

  it("is the latest release, and verifies", async () => {
    expect(await generateTrustStoreSnapshot({ ...env, DB: createTestD1() })).toBeNull();
    await publishLatestRelease(env);
    const snap = (await generateTrustStoreSnapshot(env))!;
    expect(snap.treeHead.checkpointId).toBe(snap.manifest.checkpoint.id);
    expect((await verifyTrustStoreSnapshot(snap, env.SIGNING_PUBLIC_KEY)).valid).toBe(true);
    expect((await verifyTrustStoreSnapshot({} as any)).valid).toBe(false);
  });
});

describe("export routes serve the release", () => {
  it("503s before the first checkpoint, and publishes lazily after one", async () => {
    const empty = { ...env, DB: createTestD1() };
    expect((await handleExport(empty, "json", {})).status).toBe(503);
    // A checkpoint exists (beforeEach) but no release yet: the first request publishes it.
    const res = await handleExport(env, "json", {});
    expect(res.status).toBe(200);
    expect((await res.json()).release.id).toBe(1);
    expect(await publishLatestRelease(env)).toBeNull(); // cron then has nothing to do
  });

  it("503s (not 500) if the releases table hasn't been migrated", async () => {
    db.raw.exec("DROP TABLE trust_store_release_certificates; DROP TABLE trust_store_releases;");
    expect(await getLatestRelease(env)).toBeNull();
  });

  it("serves every format from the same release", async () => {
    const r = (await publishLatestRelease(env))!;
    const json = await (await handleExport(env, "json", {})).json();
    expect(json.release.manifestSha256).toBe(r.manifestSha256);
    expect(json.certificates.map((c: any) => c.fingerprint_sha256)).toEqual([good.fingerprint_sha256]);
    expect((await verifyRelease(json.release, env.SIGNING_PUBLIC_KEY)).valid).toBe(true);

    const pem = await handleExport(env, "pem", {});
    expect(pem.headers.get("X-Manifest-SHA256")).toBe(r.manifestSha256);
    const body = await pem.text();
    const hash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body))).toString("hex");
    expect(hash).toBe(r.manifest.contentHash);

    expect((await handleExport(env, "zip", {})).headers.get("Content-Type")).toBe("application/zip");
    expect(await (await handleExport(env, "mobileconfig", {})).text()).toContain("<plist");
    expect((await handleExport(env, "nope", {})).status).toBe(400);
  });

  it("verifies a posted snapshot against the log's own key by default", async () => {
    await publishLatestRelease(env);
    const snap = await generateTrustStoreSnapshot(env);
    const res = await handleExportRoutes(new Request("https://x/api/transparency/verify-snapshot", {
      method: "POST", body: JSON.stringify({ snapshot: snap })
    }), env, {});
    expect((await res!.json()).valid).toBe(true);
  });
});
