import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, DAY } from "../helpers/log";
import { runValidator, queueVerification, INLINE_BATCH } from "../../src/jobs/validator";
import worker from "../../src/index";
import { MAX_CONSECUTIVE_FAILURES } from "../../src/config/constants";
import { verifyDNSTXT, verifyWHOIS } from "../../src/verification";

vi.mock("../../src/verification", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/verification")>();
  return { ...real, verifyDNSTXT: vi.fn(), verifyWHOIS: vi.fn() };
});

const dnsOK = (domain: string) => ({ success: true, domain, resolverResults: [] });

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(() => {
  db = createTestD1();
  env = { DB: db };
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  vi.mocked(verifyDNSTXT).mockReset().mockImplementation(async (d: string) => dnsOK(d) as any);
  vi.mocked(verifyWHOIS).mockReset().mockImplementation(async (r: string) => ({ success: true, ip: r }) as any);
});
afterEach(() => vi.restoreAllMocks());

/** A CA that is due for a check now. */
async function dueCA(opts: { status?: string; dns?: string[]; ip?: string[]; failures?: number; serial?: string } = {}) {
  const ca = await insertCA(db, { status: opts.status ?? "active", serial: opts.serial });
  db.raw.prepare(`UPDATE certificate_authorities SET last_check_at = ?, name_constraints_dns = ?, name_constraints_ip = ?,
    consecutive_failures = ? WHERE id = ?`).run(new Date(Date.now() - 2 * DAY).toISOString(),
    JSON.stringify(opts.dns ?? ["example.com"]), JSON.stringify(opts.ip ?? []), opts.failures ?? 0, ca.id);
  return ca;
}
const row = (id: number) => db.raw.prepare("SELECT * FROM certificate_authorities WHERE id = ?").get(id) as any;
const log = () => db.raw.prepare("SELECT check_type, target, success, details FROM verification_log ORDER BY tree_position").all() as any[];

describe("periodic validator", () => {
  it("does nothing when no CA is due", async () => {
    await insertCA(db);   // checked just now
    await runValidator(env);
    expect(log()).toHaveLength(0);
    expect(verifyDNSTXT).not.toHaveBeenCalled();
  });

  it("records a passing check with its evidence and bumps the success count", async () => {
    const ca = await dueCA({ dns: [".example.com", "example.com"], ip: ["192.0.2.0/24"] });
    await runValidator(env);
    expect(verifyDNSTXT).toHaveBeenCalledTimes(1);   // ".example.com" and "example.com" are one base domain
    const entries = log();
    expect(entries.map(e => [e.check_type, e.target, e.success])).toEqual([["dns", "example.com", 1], ["whois", "192.0.2.0/24", 1]]);
    for (const e of entries) expect(e.details).toMatch(/^Verified \[evidence sha256:[0-9a-f]{64}\]$/);
    expect(row(ca.id)).toMatchObject({ consecutive_failures: 0, successful_verification_count: 1 });
  });

  it("counts a failure without revoking before the limit", async () => {
    vi.mocked(verifyDNSTXT).mockResolvedValue({ success: false, error: "TXT record not found", resolverResults: [] } as any);
    const ca = await dueCA();
    await runValidator(env);
    expect(row(ca.id)).toMatchObject({ status: "active", consecutive_failures: 1 });
    expect(log()[0]).toMatchObject({ success: 0 });
    expect(log()[0].details).toMatch(/^TXT record not found/);
  });

  it(`revokes after ${MAX_CONSECUTIVE_FAILURES} consecutive failures`, async () => {
    vi.mocked(verifyWHOIS).mockResolvedValue({ success: false } as any);   // no error text
    const ca = await dueCA({ ip: ["192.0.2.0/24"], failures: MAX_CONSECUTIVE_FAILURES - 1 });
    await runValidator(env);
    expect(row(ca.id)).toMatchObject({ status: "revoked", consecutive_failures: MAX_CONSECUTIVE_FAILURES });
    const revoked = log().find(e => e.check_type === "certificate_revoked");
    expect(revoked.details).toMatch(/Last error: WHOIS verification failed$/);
  });

  it("uses a generic message when DNS fails without one", async () => {
    vi.mocked(verifyDNSTXT).mockResolvedValue({ success: false, resolverResults: [] } as any);
    const ca = await dueCA({ failures: MAX_CONSECUTIVE_FAILURES - 1 });
    await runValidator(env);
    expect(log().find(e => e.check_type === "certificate_revoked").details).toMatch(/DNS verification failed$/);
    expect(row(ca.id).status).toBe("revoked");
  });

  it("treats a stored name that is no longer a valid domain as a failure, with no evidence", async () => {
    const ca = await dueCA({ dns: ["-bad-.example"] });
    await runValidator(env);
    expect(verifyDNSTXT).not.toHaveBeenCalled();
    expect(log()[0]).toMatchObject({ check_type: "dns", success: 0 });
    expect(log()[0].details).not.toMatch(/evidence/);
    expect(row(ca.id).consecutive_failures).toBe(1);
  });

  it("marks an expired CA expired instead of checking it", async () => {
    const ca = await dueCA();
    db.raw.prepare("UPDATE certificate_authorities SET not_after = ? WHERE id = ?").run(new Date(Date.now() - DAY).toISOString(), ca.id);
    await runValidator(env);
    expect(row(ca.id).status).toBe("expired");
    expect(log()).toEqual([expect.objectContaining({ check_type: "certificate_expired", success: 0 })]);
    expect(verifyDNSTXT).not.toHaveBeenCalled();
  });

  it("checks probationary CAs on their shorter interval", async () => {
    const ca = await insertCA(db, { status: "probationary" });
    db.raw.prepare("UPDATE certificate_authorities SET last_check_at = ? WHERE id = ?")
      .run(new Date(Date.now() - 7 * 3600_000).toISOString(), ca.id);
    const active = await insertCA(db, { status: "active", serial: "02" });
    db.raw.prepare("UPDATE certificate_authorities SET last_check_at = ? WHERE id = ?")
      .run(new Date(Date.now() - 7 * 3600_000).toISOString(), active.id);
    await runValidator(env);
    expect(row(ca.id).successful_verification_count).toBe(1);
    expect(row(active.id).successful_verification_count).toBe(0);
  });
});

describe("queued checks", () => {
  const queue = () => {
    const sent: any[][] = [];
    return { sent, sendBatch: vi.fn(async (msgs: any[]) => { sent.push(msgs); }) };
  };

  it("checks at most a batch inline without a queue", async () => {
    for (let i = 0; i < INLINE_BATCH + 2; i++) await dueCA({ serial: String(100 + i) });
    await runValidator(env);
    expect(verifyDNSTXT).toHaveBeenCalledTimes(INLINE_BATCH);
  });

  it("queues every due CA, 100 per batch, instead of checking them", async () => {
    const q = queue();
    for (let i = 0; i < 101; i++) await dueCA({ serial: String(100 + i) });
    await insertCA(db, { serial: "999" });                 // not due
    await runValidator({ ...env, VERIFY_QUEUE: q });
    expect(verifyDNSTXT).not.toHaveBeenCalled();
    expect(q.sent.map(b => b.length)).toEqual([100, 1]);
    expect(q.sent[0][0]).toEqual({ body: { caId: expect.any(Number) } });
  });

  it("checks a queued CA once, skipping it when it is no longer due", async () => {
    const ca = await dueCA();
    await queueVerification(env, { caId: ca.id });
    await queueVerification(env, { caId: ca.id });         // duplicate message
    await queueVerification(env, { caId: 12345 });         // unknown CA
    expect(verifyDNSTXT).toHaveBeenCalledTimes(1);
    expect(row(ca.id).successful_verification_count).toBe(1);
  });

  it("the consumer acks each check, and retries one that fails", async () => {
    const ca = await dueCA();
    const msg = (caId: number) => ({ body: { caId }, ack: vi.fn(), retry: vi.fn() });
    const ok = msg(ca.id);
    await worker.queue({ messages: [ok] } as any, env);
    expect(ok.ack).toHaveBeenCalled();
    const broken = msg(ca.id);
    await worker.queue({ messages: [broken] } as any, { DB: { prepare: () => { throw new Error("db down"); } } } as any);
    expect(broken.retry).toHaveBeenCalled();
    expect(broken.ack).not.toHaveBeenCalled();
  });
});
