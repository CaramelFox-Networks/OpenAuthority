import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "./helpers/d1";
import { insertCA, appendAt } from "./helpers/log";
import { makeCA } from "./helpers/certs";
import { pagination, paginationFromURL } from "../src/utils/pagination";
import { csvField } from "../src/routes/audit";
import { promoteEligibleCertificates } from "../src/jobs/ca-promotion";
import { parseCertificate } from "../src/certificate";
import worker from "../src/index";

describe("pagination", () => {
  it("computes the offset from the clamped limit", () => {
    expect(pagination(2, 1000)).toEqual({ page: 2, limit: 100, offset: 100 });
    expect(pagination(1, 0)).toEqual({ page: 1, limit: 1, offset: 0 });
  });

  it("never yields NaN", () => {
    for (const q of ["page=abc&limit=xyz", "page=-3&limit=-1", "page=1e9&limit=1.5", ""]) {
      const p = paginationFromURL(new URL(`https://x/?${q}`));
      expect(Number.isFinite(p.offset)).toBe(true);
      expect(p.page).toBeGreaterThanOrEqual(1);
      expect(p.limit).toBeGreaterThanOrEqual(1);
      expect(p.limit).toBeLessThanOrEqual(100);
    }
  });
});

describe("CSV export", () => {
  it("quotes fields and doubles embedded quotes", () => {
    expect(csvField('CN=A "B", O=C')).toBe('"CN=A ""B"", O=C"');
    expect(csvField(null)).toBe('""');
    expect(csvField(7)).toBe('"7"');
  });

  it("neutralises spreadsheet formulas from certificate-controlled fields", () => {
    for (const evil of ["=HYPERLINK(\"http://x\")", "+cmd", "-1+1", "@SUM(A1)"]) {
      expect(csvField(evil).startsWith(`"'`)).toBe(true);
    }
  });
});

describe("promotion", () => {
  let db: ReturnType<typeof createTestD1>;
  let env: any;
  beforeEach(async () => {
    db = createTestD1();
    env = { DB: db };
    for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  });
  afterEach(() => vi.restoreAllMocks());

  async function candidate(fields: { failures?: number; lastCheckHoursAgo?: number }) {
    const ca = await insertCA(db, { status: "probationary" });
    db.raw.prepare(`UPDATE certificate_authorities SET created_at = ?, successful_verification_count = 30,
      consecutive_failures = ?, last_check_at = ? WHERE id = ?`).run(
      new Date(Date.now() - 8 * 86400_000).toISOString(), fields.failures ?? 0,
      new Date(Date.now() - (fields.lastCheckHoursAgo ?? 1) * 3600_000).toISOString(), ca.id);
    return ca;
  }
  const status = (id: number) => (db.raw.prepare("SELECT status FROM certificate_authorities WHERE id = ?").get(id) as any).status;

  it("promotes a CA with a clean, recent record", async () => {
    const ca = await candidate({});
    await promoteEligibleCertificates(env);
    expect(status(ca.id)).toBe("active");
  });

  it("promotes only together with its log entry, and once when two runs overlap", async () => {
    const ca = await candidate({});
    const promotions = () => db.raw.prepare("SELECT COUNT(*) AS n FROM verification_log WHERE check_type = 'certificate_promoted'").get() as any;
    db.raw.exec("CREATE TRIGGER full BEFORE INSERT ON verification_log BEGIN SELECT RAISE(ABORT, 'disk full'); END;");
    await expect(promoteEligibleCertificates(env)).rejects.toThrow(/disk full/);
    expect(status(ca.id)).toBe("probationary");
    db.raw.exec("DROP TRIGGER full");
    await Promise.all([promoteEligibleCertificates(env), promoteEligibleCertificates(env)]);
    expect(status(ca.id)).toBe("active");
    expect(promotions().n).toBe(1);
  });

  it("measures probation from the log: a reissue while probationary starts it over", async () => {
    // CA 1 enrolled 8 days ago, still probationary, re-enrolled as CA 2 yesterday: CA 2 starts over
    const old = await insertCA(db, { status: "probationary" });
    await appendAt(env, { caId: old.id, checkType: "certificate_added", target: old.subject,
      details: `Certificate added. Fingerprint: ${old.fingerprint_sha256}`, checkedAt: new Date(Date.now() - 8 * 86400_000) });
    const next = await insertCA(db, { status: "probationary", dns: "next.example", serial: "02" });
    db.raw.prepare("UPDATE certificate_authorities SET successful_verification_count = 30, created_at = ? WHERE id = ?")
      .run(new Date(Date.now() - 8 * 86400_000).toISOString(), next.id);
    await appendAt(env, { caId: old.id, checkType: "certificate_superseded", target: old.subject,
      details: `Superseded by CA ${next.id} (Fingerprint: ${next.fingerprint_sha256})`, checkedAt: new Date(Date.now() - 86400_000) });
    await appendAt(env, { caId: next.id, checkType: "certificate_reenrolled", target: next.subject,
      details: `Re-enrolled from CA ${old.id} (fingerprint sha256 ${old.fingerprint_sha256}). Fingerprint: ${next.fingerprint_sha256}`,
      checkedAt: new Date(Date.now() - 86400_000) });
    db.raw.prepare("UPDATE certificate_authorities SET superseded_by = ? WHERE id = ?").run(next.id, old.id);
    await promoteEligibleCertificates(env);
    expect(status(next.id)).toBe("probationary");

    // Enrolled 2 days ago, though its row says 8: the log decides
    const young = await insertCA(db, { status: "probationary", dns: "young.example", serial: "03" });
    db.raw.prepare("UPDATE certificate_authorities SET successful_verification_count = 30, created_at = ? WHERE id = ?")
      .run(new Date(Date.now() - 8 * 86400_000).toISOString(), young.id);
    await appendAt(env, { caId: young.id, checkType: "certificate_added", target: young.subject,
      details: `Certificate added. Fingerprint: ${young.fingerprint_sha256}`, checkedAt: new Date(Date.now() - 2 * 86400_000) });
    await promoteEligibleCertificates(env);
    expect(status(young.id)).toBe("probationary");
  });

  it("does not promote with outstanding failures or a stale last check", async () => {
    const failing = await candidate({ failures: 1 });
    const stale = await insertCA(db, { status: "probationary", dns: "stale.example", serial: "09" });
    db.raw.prepare(`UPDATE certificate_authorities SET created_at = ?, successful_verification_count = 30,
      last_check_at = ? WHERE id = ?`).run(new Date(Date.now() - 8 * 86400_000).toISOString(),
      new Date(Date.now() - 20 * 3600_000).toISOString(), stale.id);
    await promoteEligibleCertificates(env);
    expect(status(failing.id)).toBe("probationary");
    expect(status(stale.id)).toBe("probationary");
  });
});

describe("upload limits", () => {
  it("caps the number of name constraints", async () => {
    const names = Array.from({ length: 33 }, (_, i) => ({ dns: `d${i}.example.com` }));
    await expect(parseCertificate(await makeCA(names, []))).rejects.toThrow(/at most 32/);
  });
});

describe("error handling", () => {
  it("does not leak internal error messages", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    const env = { DB: { prepare: () => { throw new Error("SECRET internal detail"); }, withSession() { return this; } } } as any;
    const res = await worker.fetch(new Request("https://x/api/certificates"), env);
    expect(res.status).toBe(500);
    const body = await res.text();
    expect(body).not.toContain("SECRET");
    expect(JSON.parse(body)).toMatchObject({ error: "Internal error", errorId: expect.any(String) });
    vi.restoreAllMocks();
  });
});
