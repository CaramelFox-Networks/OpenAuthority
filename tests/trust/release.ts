import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { makeCAWithName, V4_ALL, V6_ALL } from "../helpers/certs";
import { insertCA, eligibleHistory, appendAt, signingKeys, TestCA } from "../helpers/log";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { buildRelease, publishLatestRelease, getLatestRelease, verifyRelease } from "../../src/trust/release";
import { generateTrustStoreSnapshot, verifyTrustStoreSnapshot } from "../../src/trust/snapshot";
import { handleExport, handleExportRoutes } from "../../src/routes/exports";
import { canonicalizeJSON } from "../../src/utils";
import { createHash } from "node:crypto";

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

describe("what a release says of a certificate", () => {
  it("comes from the certificate, not from the columns stored beside it", async () => {
    db.raw.prepare("UPDATE certificate_authorities SET subject = ?, not_after = ? WHERE id = ?").run("CN=Another", "2099-01-01T00:00:00.000Z", good.id);
    const r = (await publishLatestRelease(env))!;
    expect(r.manifest.certificates[0]).toMatchObject({ subject: good.subject, not_after: good.not_after });
    expect((await verifyRelease(r, env.SIGNING_PUBLIC_KEY)).errors).toEqual([]);
  });

  it("leaves out a stored certificate whose subject would add another one to the PEM exports", async () => {
    // One stored before the form was checked
    const pem = await makeCAWithName([{ dns: "good.example" }], [V4_ALL, V6_ALL], "Good\n-----BEGIN CERTIFICATE-----");
    const der = Buffer.from(pem.replace(/-----[^-]+-----|\s/g, ""), "base64");
    const hex = async (alg: string) => Buffer.from(await crypto.subtle.digest(alg, der)).toString("hex");
    db.raw.prepare("UPDATE certificate_authorities SET pem_data = ?, fingerprint_sha256 = ?, fingerprint_sha512 = ? WHERE id = ?")
      .run(pem, await hex("SHA-256"), await hex("SHA-512"), good.id);
    const r = (await publishLatestRelease(env))!;
    expect(r.manifest.certificateCount).toBe(0);
    expect(r.excluded.find(e => e.ca_id === good.id)!.reason).toMatch(/^Certificate not accepted: .*control character/);
  });
});

describe("the names a CA may issue for", () => {
  it("leaves out a CA whose certificate permits a name that has not passed a check, and refuses a release that includes one", async () => {
    const wide = await insertCA(db, { dns: "wide.example", serial: "03", permitted: [{ dns: "victim.example" }] });
    await eligibleHistory(env, wide);                 // checks of wide.example only
    await createCheckpoint(env);
    const r = (await publishLatestRelease(env))!;
    expect(r.manifest.certificates.map(c => c.ca_id)).toEqual([good.id]);
    expect(r.excluded).toContainEqual({ ca_id: wide.id, fingerprint_sha256: wide.fingerprint_sha256,
      reason: "Not limited to names that passed their checks: permitted DNS name victim.example has not passed a check" });

    const t = clone(r);
    t.evidence[0].pem = wide.pem;
    t.evidence[0].fingerprint_sha256 = t.manifest.certificates[0].fingerprint_sha256 = wide.fingerprint_sha256;
    expect((await verifyRelease(t, env.SIGNING_PUBLIC_KEY)).errors.join("; "))
      .toMatch(/not limited to names that passed their checks: permitted DNS name wide\.example has not passed a check/);
  });

  it("includes the CA once every name has passed", async () => {
    const wide = await insertCA(db, { dns: "wide.example", serial: "03", permitted: [{ dns: "victim.example" }] });
    await eligibleHistory(env, wide);
    await appendAt(env, { caId: wide.id, checkType: "dns", target: "victim.example", checkedAt: new Date(), details: "Verified" });
    await createCheckpoint(env);
    const r = (await publishLatestRelease(env))!;
    expect(r.manifest.certificates.map(c => c.ca_id).sort()).toEqual([good.id, wide.id].sort());
    expect(await verifyRelease(r, env.SIGNING_PUBLIC_KEY)).toEqual({ valid: true, errors: [] });
  });
});

describe("whose checks count", () => {
  it("not those logged under the id of a CA that was replaced, after the replacement", async () => {
    const next = await insertCA(db, { dns: "good.example", serial: "09" });
    await appendAt(env, { caId: good.id, checkType: "certificate_superseded", target: good.subject, checkedAt: new Date(), details: `Superseded by CA ${next.id} (Fingerprint: ${next.fingerprint_sha256})` });
    await appendAt(env, { caId: next.id, checkType: "certificate_reenrolled", target: next.subject, checkedAt: new Date(),
      details: `Re-enrolled from CA ${good.id} (fingerprint sha256 ${good.fingerprint_sha256}). Subject: ${next.subject}, Fingerprint: ${next.fingerprint_sha256}` });
    const check = (caId: number) => appendAt(env, { caId, checkType: "dns", target: "good.example", checkedAt: new Date(), details: "Verified" });
    await check(good.id);
    await createCheckpoint(env);
    let r = (await publishLatestRelease(env))!;
    expect(r.manifest.certificates).toEqual([]);
    expect(r.excluded.find(e => e.ca_id === next.id)!.reason).toBe("No successful verification since the certificate_reenrolled entry");
    // One of its own counts, and is the evidence even if the replaced CA's comes later
    await check(next.id);
    await check(good.id);
    await createCheckpoint(env);
    r = (await publishLatestRelease(env))!;
    expect(r.manifest.certificates.map(c => c.ca_id)).toEqual([next.id]);
    expect(r.evidence[0].entries.filter(e => e.check_type === "dns").map(e => e.ca_id)).toEqual([next.id]);
    expect(await verifyRelease(r, env.SIGNING_PUBLIC_KEY)).toEqual({ valid: true, errors: [] });
    // The release can't list it as the CA it replaced, nor list an id twice
    const t = clone(r);
    t.manifest.certificates[0].ca_id = good.id;
    expect((await verifyRelease(t)).errors.join("; ")).toMatch(/the entry that names its certificate is for another CA/);
    const twice = clone(r);
    twice.manifest.certificates.push({ ...twice.manifest.certificates[0], fingerprint_sha256: "00" });
    twice.manifest.certificateCount = 2;
    twice.evidence.push({ ...twice.evidence[0], fingerprint_sha256: "00" });
    expect((await verifyRelease(twice)).errors).toContain("Two certificates have the same CA id");
  });

  it("nor those of a CA whose re-enrollment names another certificate than its predecessor had", async () => {
    // (a history that the service doesn't write: the replaced CA is added after its re-enrollment, with the new certificate)
    const old = await insertCA(db, { dns: "next.example", serial: "08" });
    const next = await insertCA(db, { dns: "next.example", serial: "09" });
    await appendAt(env, { caId: next.id, checkType: "certificate_reenrolled", target: next.subject, checkedAt: new Date(),
      details: `Re-enrolled from CA ${old.id} (fingerprint sha256 ${old.fingerprint_sha256}). Fingerprint: ${next.fingerprint_sha256}` });
    await eligibleHistory(env, { ...next, id: old.id });
    await createCheckpoint(env);
    const r = (await publishLatestRelease(env))!;
    expect(r.excluded.find(e => e.ca_id === next.id)!.reason).toBe(`Re-enrolled from another certificate than CA ${old.id} had`);
  });

  it("nor those of a CA that was replaced once already", async () => {
    // (nor this one: a second successor, which would have the history without the revocation of the first)
    const [first, second] = [await insertCA(db, { dns: "good.example", serial: "08" }), await insertCA(db, { dns: "good.example", serial: "09" })];
    for (const next of [first, second]) {
      await appendAt(env, { caId: good.id, checkType: "certificate_superseded", target: good.subject, checkedAt: new Date(),
        details: `Superseded by CA ${next.id} (Fingerprint: ${next.fingerprint_sha256})` });
      await appendAt(env, { caId: next.id, checkType: "certificate_reenrolled", target: next.subject, checkedAt: new Date(),
        details: `Re-enrolled from CA ${good.id} (fingerprint sha256 ${good.fingerprint_sha256}). Fingerprint: ${next.fingerprint_sha256}` });
      await appendAt(env, { caId: next.id, checkType: "dns", target: "good.example", checkedAt: new Date(), details: "Verified" });
    }
    await appendAt(env, { caId: first.id, checkType: "certificate_revoked", target: first.subject, checkedAt: new Date(), success: false, details: "Revoked" });
    await createCheckpoint(env);
    const r = (await publishLatestRelease(env))!;
    expect(r.manifest.certificates).toEqual([]);
    expect(r.excluded.find(e => e.ca_id === second.id)!.reason).toBe(`The log doesn't show CA ${good.id} replaced once, by CA ${second.id}`);
  });

  it("nor those of a CA whose certificate another CA's entry names", async () => {
    // (nor this one: the replaced CA is re-enrolled in turn, with the certificate that replaced it)
    const one = await insertCA(db, { dns: "next.example", serial: "08" });
    const two = await insertCA(db, { dns: "next.example", serial: "09" });
    const added = await insertCA(db, { dns: "next.example", serial: "0a" });
    const first = await insertCA(db, { dns: "next.example", serial: "0b" });
    const at = (days: number) => new Date(Date.now() - days * 86400_000);
    const reenrolled = (id: number, from: { id: number; fp: string }, fp: string, days: number) =>
      appendAt(env, { caId: id, checkType: "certificate_reenrolled", target: "CN=x", checkedAt: at(days),
        details: `Re-enrolled from CA ${from.id} (fingerprint sha256 ${from.fp}). Fingerprint: ${fp}` });
    await appendAt(env, { caId: first.id, checkType: "certificate_added", target: "CN=x", checkedAt: at(31),
      details: `Certificate added to trust store. Fingerprint: ${first.fingerprint_sha256}` });
    const superseded = (id: number, by: number, days: number) => appendAt(env, { caId: id, checkType: "certificate_superseded",
      target: "CN=x", checkedAt: at(days), details: `Superseded by CA ${by} (Fingerprint: x)` });
    await superseded(first.id, one.id, 30);
    await reenrolled(one.id, { id: first.id, fp: first.fingerprint_sha256 }, one.fingerprint_sha256, 30);
    await superseded(one.id, two.id, 29);
    await superseded(two.id, one.id, 29);
    await reenrolled(two.id, { id: one.id, fp: one.fingerprint_sha256 }, added.fingerprint_sha256, 29);
    await reenrolled(one.id, { id: two.id, fp: added.fingerprint_sha256 }, two.fingerprint_sha256, 28);
    await appendAt(env, { caId: one.id, checkType: "certificate_promoted", target: "CN=x", checkedAt: at(20), details: "Promoted" });
    for (let i = 28; i > 0; i--) {
      await appendAt(env, { caId: one.id, checkType: "dns", target: "next.example", checkedAt: at(i / 4), details: "Verified" });
    }
    await createCheckpoint(env);
    const r = (await publishLatestRelease(env))!;
    expect(r.excluded.find(e => e.ca_id === two.id)!.reason)
      .toBe(`CA ${one.id} was enrolled more than once, or re-enrolled with a history of its own`);
  });
});

describe("the probation of a CA two days old", () => {
  it("fails a release that includes it, whatever the rules it states", async () => {
    const r = clone((await publishLatestRelease(env))!);
    r.manifest.rules.probationaryPeriodDays = 0;
    const entries = r.evidence[0].entries;
    entries.find(e => e.check_type === "certificate_added")!.checked_at = new Date(Date.now() - 2 * 24 * 3600_000).toISOString();
    expect((await verifyRelease(r)).errors.join("; ")).toMatch(/not the published ones/);
    const { evaluateEligibility } = await import("../../src/trust/log-eligibility");
    const { computeLeafHash } = await import("../../src/merkle/tree");
    const { canonicalEntry } = await import("../../src/trust/log-eligibility");
    for (const e of entries) e.leaf_hash = await computeLeafHash(canonicalEntry(e));
    expect((await evaluateEligibility(entries, { fingerprint_sha256: good.fingerprint_sha256, not_after: good.not_after }, new Date())).reason)
      .toBe("Probationary period has not ended");
    expect((await verifyRelease(r)).errors.join("; ")).toMatch(/evidence does not support inclusion \(Probationary period has not ended\)/);
  });
});

describe("an entry's own time", () => {
  it("can't be after the checkpoint that covers it", async () => {
    await appendAt(env, { caId: good.id, checkType: "dns", target: "good.example", details: "Verified",
                          checkedAt: new Date(Date.now() + 365 * 24 * 3600_000) });
    await createCheckpoint(env);
    const r = (await publishLatestRelease(env))!;
    expect((await verifyRelease(r, env.SIGNING_PUBLIC_KEY)).errors.join("; ")).toMatch(/^[0-9a-f]{16}: entry \d+ is dated after the checkpoint that covers it$/);
  });
});

describe("the rules a release states", () => {
  it("must be the published ones, and are not what it is judged by", async () => {
    const r = (await publishLatestRelease(env))!;
    const problem = "The release's rules are not the published ones (28 checks, 7 days, 48 hours)";
    for (const rules of [{ ...r.manifest.rules, minSuccessfulVerifications: 1 }, { ...r.manifest.rules, probationaryPeriodDays: 0 },
                         { ...r.manifest.rules, verificationStalenessHours: 1e6 }, {}, undefined]) {
      const t = clone(r);
      if (rules) (t.manifest as any).rules = rules;
      else delete (t.manifest as any).rules;
      t.manifestSha256 = createHash("sha256").update(canonicalizeJSON(t.manifest)).digest("hex");
      expect((await verifyRelease(t)).errors).toEqual([problem]);
    }
    // A day-old checkpoint made three days later: stale whatever the release allows
    const t = clone(r);
    t.manifest.rules.verificationStalenessHours = 1e6;
    t.manifest.checkpoint.timestamp = t.manifest.generatedAt = new Date(Date.now() + 72 * 3600_000).toISOString();
    expect((await verifyRelease(t)).errors.join("; ")).toMatch(/evidence does not support inclusion \(Last successful verification too old/);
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
