import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { resolve } from "node:path";
import { createTestD1 } from "../helpers/d1";
import { insertCA, eligibleHistory, signingKeys, appendAt } from "../helpers/log";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { buildRelease, publishLatestRelease, getLatestRelease, verifyRelease } from "../../src/trust/release";
import { handleExport, handleGetSnapshot } from "../../src/routes/exports";
import { RUNTIME_SCHEMA, ensureSchema } from "../../src/db/schema";
import { storeEvidence, getEvidence, dnsEvidence } from "../../src/services/evidence";
import { canonicalizeJSON } from "../../src/utils";

// Production failure on 2026-11-28, reproduced: the release tables were
// missing or half-created after a migration didn't apply cleanly, and a
// release was saved without its evidence. Exports must recover on their own
// and never serve an incomplete release.

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  const ca = await insertCA(db, { dns: "good.example" });
  await eligibleHistory(env, ca);
  await createCheckpoint(env);
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const exportJSON = async () => {
  const res = await handleExport(env, "json", {});
  return { status: res.status, body: res.status === 200 ? await res.json() : await res.text() };
};
/** A fresh binding to the same database, as a new Worker isolate would have: ensureSchema runs again. */
const newIsolate = () => { env.DB = { ...db }; };
const tableExists = (name: string) =>
  !!db.raw.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(name);

describe("release recovery through the export routes", () => {
  it("creates missing tables itself and serves the release (migrations not applied)", async () => {
    db.raw.exec(`DROP TABLE trust_store_release_certificates; DROP TABLE trust_store_releases;
                 DROP TABLE verification_evidence;`);
    newIsolate();
    const r = await exportJSON();
    expect(r.status).toBe(200);
    expect(r.body.release.evidence).toHaveLength(1);
    expect(tableExists("trust_store_releases") && tableExists("verification_evidence")).toBe(true);
  });

  it("repairs a release that was saved without its evidence (the production state)", async () => {
    // What production had: the release row, no evidence rows.
    const cp = db.raw.prepare("SELECT * FROM transparency_checkpoints ORDER BY id DESC").get() as any;
    const built = await buildRelease(env, cp);
    db.raw.prepare(`INSERT INTO trust_store_releases (checkpoint_id, manifest, manifest_sha256, signature, certificate_count, excluded, created_at)
      VALUES (?, ?, ?, ?, ?, '[]', 'x')`).run(cp.id, canonicalizeJSON(built.manifest), built.manifestSha256, built.signature, 1);

    expect(await getLatestRelease(env)).toBeNull();             // never read as a release

    const snap = await handleGetSnapshot(env, {});               // snapshot no longer serves it
    expect(snap.status).toBe(200);
    expect((await snap.json()).evidence).toHaveLength(1);

    const r = await exportJSON();
    expect(r.status).toBe(200);
    expect((await verifyRelease(r.body.release, env.SIGNING_PUBLIC_KEY)).valid).toBe(true);
    expect((db.raw.prepare("SELECT COUNT(*) AS n FROM trust_store_releases").get() as any).n).toBe(1);
  });

  it("saves a release atomically: if the evidence can't be saved, nothing is", async () => {
    // An evidence table that rejects every row
    db.raw.exec(`DROP TABLE trust_store_release_certificates;
      CREATE TABLE trust_store_release_certificates (release_id INTEGER NOT NULL, fingerprint_sha256 TEXT NOT NULL,
        evidence TEXT NOT NULL CHECK (length(evidence) < 5), PRIMARY KEY (release_id, fingerprint_sha256));`);
    await expect(publishLatestRelease(env)).rejects.toThrow(/CHECK constraint/);
    expect((db.raw.prepare("SELECT COUNT(*) AS n FROM trust_store_releases").get() as any).n).toBe(0);

    // ...and the routes answer 503, not 500
    expect((await exportJSON()).status).toBe(503);
    expect((await handleGetSnapshot(env, {})).status).toBe(503);
  });

  it("keeps serving the previous complete release if publishing a newer one fails", async () => {
    const first = (await exportJSON()).body.release;
    await appendAt(env, { caId: 1, checkType: "dns", target: "good.example", checkedAt: new Date(), details: "Verified" });
    await createCheckpoint(env);
    // New evidence rows are rejected; existing ones are untouched.
    db.raw.exec(`CREATE TRIGGER reject_evidence BEFORE INSERT ON trust_store_release_certificates
      BEGIN SELECT RAISE(ABORT, 'evidence insert rejected'); END;`);
    const r = await exportJSON();
    expect(r.status).toBe(200);
    expect(r.body.release.manifestSha256).toBe(first.manifestSha256);
  });

  it("publishes a newer checkpoint's release on request without waiting for cron", async () => {
    const first = (await exportJSON()).body.release;
    await appendAt(env, { caId: 1, checkType: "dns", target: "good.example", checkedAt: new Date(), details: "Verified" });
    await createCheckpoint(env);
    const r = await exportJSON();
    expect(r.body.release.manifest.checkpoint.id).toBe(first.manifest.checkpoint.id + 1);
  });

  it("evidence storage and reads create their table if missing", async () => {
    db.raw.exec("DROP TABLE verification_evidence;");
    newIsolate();
    const doc = dnsEvidence({ success: true, domain: "good.example", resolverResults: [] }, "ab".repeat(64));
    const hash = await storeEvidence(env, 1, doc);
    expect(await getEvidence(env, hash)).toBe(canonicalizeJSON(doc));
  });
});

describe("migrations and the runtime schema", () => {
  const dir = resolve(__dirname, "../../migrations");
  const files = readdirSync(dir).filter(f => f.endsWith(".sql")).sort();
  const norm = (s: string) => s.replace(/\s+/g, " ").replace(/\s*;\s*$/, "").trim();

  it("migration files contain no SQL comments", () => {
    for (const f of files) expect(readFileSync(resolve(dir, f), "utf8"), f).not.toMatch(/--|\/\*/);
  });

  it("schema.sql contains no SQL comments", () => {
    expect(readFileSync(resolve(__dirname, "../../schema.sql"), "utf8")).not.toMatch(/--|\/\*/);
  });

  it("the runtime schema is exactly migrations 0002 to 0006", () => {
    const fromFiles = ["0002_trust_store_releases.sql", "0003_verification_evidence.sql", "0004_rate_limits.sql", "0005_cron_status.sql", "0006_log_ca_success_index.sql"]
      .flatMap(f => readFileSync(resolve(dir, f), "utf8").split(";").map(norm).filter(Boolean));
    expect(RUNTIME_SCHEMA.map(norm)).toEqual(fromFiles);
  });

  it("migrations and the runtime schema apply cleanly together, repeatedly", async () => {
    const fresh = createTestD1();
    for (let i = 0; i < 2; i++) {
      for (const f of files) fresh.raw.exec(readFileSync(resolve(dir, f), "utf8"));
      await ensureSchema({ DB: fresh } as any);
    }
    expect(fresh.raw.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE name = 'trust_store_releases'").get()).toEqual({ n: 1 });
  });
});
