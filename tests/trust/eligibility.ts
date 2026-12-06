import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { appendAt, insertCA, eligibleHistory, signingKeys, DAY, HOUR, TestCA } from "../helpers/log";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { computeLeafHash } from "../../src/merkle/tree";
import { verifyCertificateEligibility } from "../../src/trust/eligibility";
import { replayStatus, canonicalEntry, evaluateEligibility, LogEntryRow } from "../../src/trust/log-eligibility";

let db: ReturnType<typeof createTestD1>;
let env: any;
let ca: TestCA;

const eligibility = (row: Partial<{ status: string }> = {}) =>
  verifyCertificateEligibility(env, { id: ca.id, status: row.status ?? "active", fingerprint_sha256: ca.fingerprint_sha256 });

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  ca = await insertCA(db);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("log-derived eligibility (fail closed)", () => {
  it("is eligible with a complete, checkpointed history", async () => {
    await eligibleHistory(env, ca);
    await createCheckpoint(env);
    expect(await eligibility()).toEqual({ eligible: true });
  });

  it("accepts the 16-hex fingerprint prefix older certificate_added entries used", async () => {
    await eligibleHistory(env, ca, new Date(), { legacyFingerprint: true });
    await createCheckpoint(env);
    expect((await eligibility()).eligible).toBe(true);
  });

  it("rejects a row whose hashes were nulled out (the old bypass)", async () => {
    await eligibleHistory(env, ca, new Date(), { promote: false });
    await createCheckpoint(env);
    // The old check skipped rows without a leaf hash, so an attacker could turn
    // any checkpointed row into a promotion without touching the tree.
    db.raw.prepare(`
      UPDATE verification_log SET check_type = 'certificate_promoted', leaf_hash = NULL, nonce = NULL
      WHERE ca_id = ? AND tree_position = 5
    `).run(ca.id);
    expect((await eligibility()).reason).toMatch(/no leaf hash or nonce/);
  });

  it("a unique position means rows cannot be injected inside a checkpoint", async () => {
    await eligibleHistory(env, ca);
    await createCheckpoint(env);
    expect(() => db.raw.prepare(`
      INSERT INTO verification_log (ca_id, check_type, target, success, details, checked_at, tree_position)
      VALUES (?, 'certificate_promoted', 't', 1, 'x', 'x', 3)
    `).run(ca.id)).toThrow(/UNIQUE/);
  });

  it("rejects an edited entry", async () => {
    await eligibleHistory(env, ca);
    await createCheckpoint(env);
    db.raw.prepare("UPDATE verification_log SET details = 'edited' WHERE check_type = 'dns' AND ca_id = ? AND tree_position = 3").run(ca.id);
    expect((await eligibility()).reason).toMatch(/does not match its leaf hash/);
  });

  it("rejects a rewritten row whose new leaf hash is not the leaf in the signed tree", async () => {
    await eligibleHistory(env, ca);
    await createCheckpoint(env);
    const row = db.raw.prepare("SELECT * FROM verification_log WHERE check_type = 'certificate_promoted'").get() as LogEntryRow;
    const forged = { ...row, details: "promoted (forged)" };
    const leaf = await computeLeafHash(canonicalEntry(forged));
    db.raw.prepare("UPDATE verification_log SET details = ?, leaf_hash = ? WHERE tree_position = ?")
      .run(forged.details, leaf, row.tree_position);
    expect((await eligibility()).reason).toMatch(/not the leaf in the signed tree/);
  });

  it("ignores entries newer than the latest checkpoint", async () => {
    await eligibleHistory(env, ca, new Date(), { promote: false });
    await createCheckpoint(env);
    await appendAt(env, { caId: ca.id, checkType: "certificate_promoted", target: ca.subject, checkedAt: new Date(), details: "promoted" });
    expect((await eligibility()).reason).toMatch(/Log status is probationary/);
    await createCheckpoint(env);
    expect((await eligibility()).eligible).toBe(true);
  });

  it("requires the database AND the log to say active", async () => {
    await eligibleHistory(env, ca);
    await createCheckpoint(env);
    expect((await eligibility({ status: "revoked" })).eligible).toBe(false);

    await appendAt(env, { caId: ca.id, checkType: "certificate_revoked", target: ca.subject, checkedAt: new Date(), success: false, details: "revoked" });
    await createCheckpoint(env);
    expect((await eligibility()).reason).toMatch(/Log status is revoked/);
  });

  it("restores eligibility on reinstatement", async () => {
    await eligibleHistory(env, ca);
    await appendAt(env, { caId: ca.id, checkType: "certificate_revoked", target: ca.subject, checkedAt: new Date(Date.now() - HOUR), success: false, details: "revoked" });
    await appendAt(env, { caId: ca.id, checkType: "certificate_reinstated", target: ca.subject, checkedAt: new Date(Date.now() - HOUR / 2),
      details: "Certificate reinstated. Restored status: active. Scheduled for immediate re-verification." });
    await createCheckpoint(env);
    expect((await eligibility()).eligible).toBe(true);
  });

  it("rejects a certificate_added entry that names another certificate", async () => {
    const other = await insertCA(db, { dns: "other.example", serial: "02" });
    await eligibleHistory(env, { ...ca, fingerprint_sha256: other.fingerprint_sha256 });
    await createCheckpoint(env);
    expect((await eligibility()).reason).toMatch(/does not name this certificate/);
  });

  it("rejects stale, too-few, probationary and expired cases", async () => {
    await eligibleHistory(env, ca, new Date(), { lastCheckHoursAgo: 60 });
    await createCheckpoint(env);
    expect((await eligibility()).reason).toMatch(/too old/);

    db = createTestD1(); env = { ...env, DB: db }; ca = await insertCA(db);
    await eligibleHistory(env, ca, new Date(), { checks: 20 });
    await createCheckpoint(env);
    expect((await eligibility()).reason).toMatch(/Insufficient verifications: 20\/28/);

    db = createTestD1(); env = { ...env, DB: db }; ca = await insertCA(db);
    await eligibleHistory(env, ca, new Date(), { addedDaysAgo: 6.9 });
    await createCheckpoint(env);
    expect((await eligibility()).reason).toMatch(/Probationary period/);

    db = createTestD1(); env = { ...env, DB: db }; ca = await insertCA(db, { notAfter: new Date(Date.now() - DAY) });
    await eligibleHistory(env, ca);
    await createCheckpoint(env);
    expect((await eligibility()).reason).toMatch(/expired/);
  });

  it("requires every domain to be fresh, not just the most recently checked one", async () => {
    await eligibleHistory(env, ca);                                   // example.com, 2 hours ago
    await appendAt(env, { caId: ca.id, checkType: "dns", target: "second.example", checkedAt: new Date(Date.now() - 60 * HOUR), details: "Verified" });
    await appendAt(env, { caId: ca.id, checkType: "dns", target: "second.example", checkedAt: new Date(Date.now() - HOUR), success: false, details: "TXT record missing" });
    await appendAt(env, { caId: ca.id, checkType: "dns", target: "example.com", checkedAt: new Date(Date.now() - HOUR), details: "Verified" });
    await createCheckpoint(env);
    expect((await eligibility()).reason).toMatch(/too old: .* \(dns second\.example\)$/);

    // second.example passes again: eligible
    await appendAt(env, { caId: ca.id, checkType: "dns", target: "second.example", checkedAt: new Date(Date.now() - HOUR / 2), details: "Verified" });
    await createCheckpoint(env);
    expect(await eligibility()).toEqual({ eligible: true });
  });

  it("counts only targets checked since the certificate was re-enrolled", async () => {
    const next = await insertCA(db, { dns: "next.example", serial: "02" });
    await eligibleHistory(env, ca);
    await appendAt(env, { caId: ca.id, checkType: "dns", target: "dropped.example", checkedAt: new Date(Date.now() - 5 * DAY), details: "Verified" });
    await appendAt(env, { caId: ca.id, checkType: "certificate_superseded", target: ca.subject, checkedAt: new Date(Date.now() - DAY),
      details: `Superseded by CA ${next.id}` });
    const reenrolled = { caId: next.id, checkType: "certificate_reenrolled", target: next.subject, checkedAt: new Date(Date.now() - DAY),
      details: `Re-enrolled from CA ${ca.id} (fingerprint sha256 ${ca.fingerprint_sha256}). Subject: ${next.subject}, Fingerprint: ${next.fingerprint_sha256}` };
    await appendAt(env, reenrolled);
    const rows = () => db.raw.prepare("SELECT * FROM verification_log ORDER BY tree_position").all() as unknown as LogEntryRow[];
    const cert = { fingerprint_sha256: next.fingerprint_sha256, not_after: new Date(Date.now() + 365 * DAY).toISOString() };

    // Nothing has passed since the re-enrollment
    expect((await evaluateEligibility(rows(), cert, new Date())).reason)
      .toBe("No successful verification since the certificate_reenrolled entry");

    // The domain the new certificate dropped no longer counts; the history's verifications still do
    await appendAt(env, { caId: next.id, checkType: "dns", target: "example.com", checkedAt: new Date(Date.now() - HOUR), details: "Verified" });
    const decision = await evaluateEligibility(rows(), cert, new Date());
    expect(decision).toMatchObject({ eligible: true, status: "active", successfulVerifications: 30 });
  });

  it("is not eligible before any checkpoint exists", async () => {
    await eligibleHistory(env, ca);
    expect((await eligibility()).reason).toMatch(/No signed checkpoint/);
  });
});

describe("replayStatus", () => {
  const ev = (check_type: string, details = ""): LogEntryRow =>
    ({ ca_id: 1, check_type, target: "", success: true, details, checked_at: "", nonce: "n", leaf_hash: "h", tree_position: 0 });

  it("follows the lifecycle", () => {
    expect(replayStatus([])).toBe("none");
    expect(replayStatus([ev("certificate_added")])).toBe("probationary");
    expect(replayStatus([ev("certificate_added"), ev("certificate_promoted")])).toBe("active");
    expect(replayStatus([ev("certificate_added"), ev("certificate_promoted"), ev("constraints_reevaluated")])).toBe("probationary");
    expect(replayStatus([ev("certificate_added"), ev("certificate_promoted"), ev("certificate_revoked")])).toBe("revoked");
    expect(replayStatus([ev("certificate_added"), ev("certificate_expired")])).toBe("expired");
  });

  it("only reinstates from revoked, to the recorded status", () => {
    const revoked = [ev("certificate_added"), ev("certificate_promoted"), ev("certificate_revoked")];
    expect(replayStatus([...revoked, ev("certificate_reinstated", "Restored status: active.")])).toBe("active");
    expect(replayStatus([...revoked, ev("certificate_reinstated", "Restored status: probationary (stored...)")])).toBe("probationary");
    expect(replayStatus([ev("certificate_added"), ev("certificate_expired"), ev("certificate_reinstated", "Restored status: active.")])).toBe("expired");
    expect(replayStatus([...revoked, ev("certificate_promoted")])).toBe("revoked");
  });
});
