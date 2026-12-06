import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "./helpers/d1";
import { insertCA, eligibleHistory, signingKeys } from "./helpers/log";
import { createCheckpoint } from "../src/merkle/checkpoints";
import { computeLeafHash } from "../src/merkle/tree";
import { canonicalEntry, evaluateEligibility, replayStatus, addedEntryNamesFingerprint, LogEntryRow } from "../src/trust/log-eligibility";
import { canonicalizeString } from "../src/utils/json";
import { verifyRekorEntry } from "../src/rekor/verify";
import { handleTransparencyVerify } from "../src/routes/transparency";
import { handleGetSnapshot } from "../src/routes/exports";
import { createAuditLogEntry } from "../src/services/audit-service";
import worker from "../src/index";

beforeEach(() => {
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
});
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); });

describe("JSON string canonicalization", () => {
  it("outputs characters outside the BMP as-is (they used to be rejected as lone surrogates)", () => {
    expect(canonicalizeString("CN=Café 😀")).toBe('"CN=Café 😀"');
    expect(canonicalizeString("😀😀")).toBe('"😀😀"');
  });

  it("escapes quotes and backslashes", () => {
    expect(canonicalizeString('a"b\\c')).toBe('"a\\"b\\\\c"');
  });

  it("still rejects lone low surrogates", () => {
    expect(() => canonicalizeString("a\uDC00")).toThrow(/lone low surrogate/);
  });

  it("lets an entry naming such a subject be logged and verified", async () => {
    const db = createTestD1();
    const env = { DB: db } as any;
    await insertCA(db);
    const subject = "CN=Root 🔒";
    await createAuditLogEntry(env, 1, "certificate_added", subject, true, `Subject: ${subject}`);
    const r = await (await handleTransparencyVerify(env, {})).json() as any;
    expect(r.localIntegrity).toMatchObject({ valid: true, entriesVerified: 1 });
  });
});

describe("log eligibility edge cases", () => {
  let pos = 0;
  async function row(e: Partial<LogEntryRow> & { check_type: string }): Promise<LogEntryRow> {
    const r: LogEntryRow = { id: pos + 1, ca_id: 1, target: "t", success: 1, details: null as any, checked_at: "2026-01-01T00:00:00.000Z",
      nonce: `n${pos}`, tree_position: pos++, leaf_hash: "", ...e } as LogEntryRow;
    r.leaf_hash = await computeLeafHash(canonicalEntry(r));
    return r;
  }
  beforeEach(() => { pos = 0; });

  it("treats missing details as empty", async () => {
    expect(addedEntryNamesFingerprint({ details: null } as any, "ab")).toBe(false);
    // A reinstatement that doesn't say what it restores changes nothing
    const entries = [await row({ check_type: "certificate_added" }), await row({ check_type: "certificate_revoked" }),
                     await row({ check_type: "certificate_reinstated" })];
    expect(replayStatus(entries)).toBe("revoked");
    // ...and one that isn't after a revocation changes nothing either
    expect(replayStatus([entries[0], await row({ check_type: "certificate_reinstated", details: "Restored status: active" })]))
      .toBe("probationary");
    // A re-evaluation can't bring back a revoked CA
    expect(replayStatus([...entries.slice(0, 2), await row({ check_type: "constraints_reevaluated" })])).toBe("revoked");
  });

  it("needs at least one successful check even when no minimum count applies", async () => {
    const fp = "cd".repeat(32);
    const entries = [
      await row({ check_type: "certificate_added", checked_at: "2026-01-01T00:00:00.000Z", details: `Fingerprint: ${fp}` }),
      await row({ check_type: "certificate_promoted", checked_at: "2026-01-09T00:00:00.000Z" }),
      await row({ check_type: "dns", success: 0, checked_at: "2026-01-10T00:00:00.000Z" })
    ];
    const r = await evaluateEligibility(entries, { fingerprint_sha256: fp, not_after: "2030-01-01T00:00:00Z" },
      new Date("2026-01-10T01:00:00Z"), { minSuccessfulVerifications: 0, probationaryPeriodDays: 7, verificationStalenessHours: 48 });
    expect(r).toMatchObject({ eligible: false, reason: "No successful verification since the certificate_added entry" });
  });
});

describe("Rekor entry checks", () => {
  const UUID = "108e9186e8c5677a" + "a".repeat(64);
  const HASH = "b".repeat(64);
  const stub = (spec: unknown) => vi.stubGlobal("fetch", vi.fn(async () =>
    new Response(JSON.stringify({ [UUID]: { body: btoa(JSON.stringify({ spec })) } }))));

  it("accepts a matching entry when no key is required", async () => {
    stub({ data: { hash: { value: HASH } } });
    expect(await verifyRekorEntry(UUID, HASH)).toEqual({ valid: true });
  });

  it("rejects an entry with no public key when one is required", async () => {
    stub({ data: { hash: { value: HASH } } });
    expect((await verifyRekorEntry(UUID, HASH, "MFkw")).error).toMatch(/not signed with this log's key/);
  });
});

describe("self-check and snapshot routes", () => {
  let db: ReturnType<typeof createTestD1>;
  let env: any;
  beforeEach(async () => {
    db = createTestD1();
    env = { DB: db, ...(await signingKeys()) };
    const ca = await insertCA(db);
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("offline"); }));
    await eligibleHistory(env, ca, new Date(), { checks: 4 });
    await createCheckpoint(env);
  });

  it("reports a confirmed Rekor anchor", async () => {
    const cp = db.raw.prepare("SELECT * FROM transparency_checkpoints").get() as any;
    const uuid = "108e9186e8c5677a" + "c".repeat(64);
    db.raw.prepare("UPDATE transparency_checkpoints SET rekor_entry_uuid = ?").run(uuid);
    const pem = `-----BEGIN PUBLIC KEY-----\n${env.SIGNING_PUBLIC_KEY}\n-----END PUBLIC KEY-----\n`;
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({ [uuid]: { body: btoa(JSON.stringify({ spec: {
      data: { hash: { value: cp.checkpoint_hash } }, signature: { publicKey: { content: btoa(pem) } } } })) } }))));
    const r = await (await handleTransparencyVerify(env, {})).json() as any;
    expect(r.externalAnchors.rekor).toMatchObject({ verified: 1, total: 1 });
    expect(r.externalAnchors.rekor.results[0].error).toBeNull();
    expect(r.summary).toMatch(/1\/1 Rekor anchors confirmed/);
  });

  it("catches a log that shrank below its latest checkpoint", async () => {
    const n = (db.raw.prepare("SELECT COUNT(*) AS n FROM verification_log").get() as any).n;
    db.raw.prepare("DELETE FROM verification_log WHERE tree_position = ?").run(n - 1);
    db.raw.prepare("DELETE FROM merkle_nodes WHERE (idx + 1) << level > ?").run(n - 1);
    const r = await (await handleTransparencyVerify(env, {})).json() as any;
    expect(r.localIntegrity.valid).toBe(true);
    expect(r.merkleTree.error).toMatch(/Log rows do not reproduce checkpoint/);
  });

  it("answers 500 if the snapshot's checkpoint is missing", async () => {
    await handleGetSnapshot(env, {});
    db.raw.exec("PRAGMA foreign_keys = OFF; DELETE FROM transparency_checkpoints;");
    await expect(handleGetSnapshot(env, {})).rejects.toThrow(/missing checkpoint/);
    expect((await worker.fetch(new Request("https://x/api/transparency/snapshot"), env)).status).toBe(500);
  });

  it("exports JSON by default", async () => {
    const res = await worker.fetch(new Request("https://x/api/export"), env);
    expect(res.headers.get("Content-Type")).toBe("application/json");
  });
});
