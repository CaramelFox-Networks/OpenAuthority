import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, appendAt, eligibleHistory, signingKeys, DAY, HOUR } from "../helpers/log";
import { forEachCA } from "../../src/jobs/each-ca";
import { IMMEDIATE_RECHECK } from "../../src/jobs/reevaluate-constraints";
import { runValidator, queueVerification, checkOverdueChecks, INLINE_BATCH, OVERDUE_GRACE_HOURS } from "../../src/jobs/validator";
import worker from "../../src/index";
import { runCron } from "../../src/jobs/cron";
import { promoteEligibleCertificates } from "../../src/jobs/ca-promotion";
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

describe("a CA whose check fails to run", () => {
  it("doesn't keep the others from theirs, and is reported", async () => {
    const [a, b, c] = [await dueCA({ dns: ["a.example"], serial: "0a" }), await dueCA({ dns: ["b.example"], serial: "0b" }),
                       await dueCA({ dns: ["c.example"], serial: "0c" })];
    vi.mocked(verifyDNSTXT).mockImplementation(async (d: string) => {
      if (d === "b.example") throw new Error("too long for a log entry");
      return dnsOK(d) as any;
    });
    // (an error that isn't caught as a failed check: the row's names can't be read)
    db.raw.prepare("UPDATE certificate_authorities SET name_constraints_dns = 'x' WHERE id = ?").run(b.id);
    await expect(runValidator(env)).rejects.toThrow(new RegExp(`^Verification failed for 1 CA\\(s\\): CA ${b.id}: `));
    expect(row(a.id).successful_verification_count).toBe(1);
    expect(row(c.id).successful_verification_count).toBe(1);
  });

  it("nor from their promotion", async () => {
    const env2 = { ...env, ...(await signingKeys()) };
    const cas = [];
    for (const serial of ["0a", "0b"]) {
      const ca = await insertCA(db, { status: "probationary", serial, dns: `x${serial}.example` });
      await eligibleHistory(env2, ca, new Date(), { promote: false });
      db.raw.prepare("UPDATE certificate_authorities SET successful_verification_count = 28, created_at = ? WHERE id = ?")
        .run(new Date(Date.now() - 10 * DAY).toISOString(), ca.id);
      cas.push(ca);
    }
    // The first one's update fails every time
    db.raw.exec(`CREATE TRIGGER refuse BEFORE UPDATE OF status ON certificate_authorities WHEN OLD.id = ${cas[0].id}
                 BEGIN SELECT RAISE(ABORT, 'too long'); END`);
    await expect(promoteEligibleCertificates(env2)).rejects.toThrow(new RegExp(`^Promotion failed for 1 CA\\(s\\): CA ${cas[0].id}: `));
    expect([row(cas[0].id).status, row(cas[1].id).status]).toEqual(["probationary", "active"]);
  });

  it("names five failures at most", async () => {
    await expect(forEachCA("Work", Array.from({ length: 7 }, (_, i) => ({ id: i + 1 })), async () => { throw new Error("no"); }))
      .rejects.toThrow("Work failed for 7 CA(s): CA 1: no; CA 2: no; CA 3: no; CA 4: no; CA 5: no; ...");
  });
});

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

describe("a check and its outcome are written together", () => {
  const rejectEntries = (when: string) => db.raw.exec(
    `CREATE TRIGGER full BEFORE INSERT ON verification_log WHEN ${when} BEGIN SELECT RAISE(ABORT, 'disk full'); END;`);
  const failing = () => vi.mocked(verifyDNSTXT).mockResolvedValue({ success: false, error: "TXT record not found", resolverResults: [] } as any);

  it("doesn't revoke a CA whose revocation can't be logged; the retry does both", async () => {
    failing();
    const ca = await dueCA({ failures: MAX_CONSECUTIVE_FAILURES - 1 });
    rejectEntries("NEW.check_type = 'certificate_revoked'");
    await expect(queueVerification(env, { caId: ca.id })).rejects.toThrow(/disk full/);
    expect(row(ca.id)).toMatchObject({ status: "active", consecutive_failures: MAX_CONSECUTIVE_FAILURES - 1 });
    expect(log()).toEqual([]);
    db.raw.exec("DROP TRIGGER full");
    await queueVerification(env, { caId: ca.id });
    expect(row(ca.id).status).toBe("revoked");
    expect(log().map(e => e.check_type)).toEqual(["dns", "certificate_revoked"]);
  });

  it("doesn't expire a CA whose expiry can't be logged; the retry does both", async () => {
    const ca = await dueCA();
    db.raw.prepare("UPDATE certificate_authorities SET not_after = ? WHERE id = ?").run(new Date(Date.now() - DAY).toISOString(), ca.id);
    rejectEntries("1");
    await expect(queueVerification(env, { caId: ca.id })).rejects.toThrow(/disk full/);
    expect(row(ca.id).status).toBe("active");
    db.raw.exec("DROP TRIGGER full");
    await queueVerification(env, { caId: ca.id });
    expect(row(ca.id).status).toBe("expired");
    expect(log().map(e => e.check_type)).toEqual(["certificate_expired"]);
  });

  it("logs no domain twice when a later one throws and the check is retried", async () => {
    const ca = await dueCA({ dns: ["example.com"], ip: ["192.0.2.0/24"] });
    vi.mocked(verifyWHOIS).mockRejectedValueOnce(new Error("killed"));
    await expect(queueVerification(env, { caId: ca.id })).rejects.toThrow("killed");
    expect(log()).toEqual([]);
    await queueVerification(env, { caId: ca.id });
    expect(log().map(e => e.target)).toEqual(["example.com", "192.0.2.0/24"]);
    expect(row(ca.id).successful_verification_count).toBe(1);
  });

  it("logs a check once when two consumers run it at the same time", async () => {
    const ca = await dueCA();
    await Promise.all([queueVerification(env, { caId: ca.id }), queueVerification(env, { caId: ca.id })]);
    expect(verifyDNSTXT).toHaveBeenCalledTimes(2);
    expect(log()).toHaveLength(1);
    expect(row(ca.id).successful_verification_count).toBe(1);

    const old = await dueCA({ serial: "02" });
    db.raw.prepare("UPDATE certificate_authorities SET not_after = ? WHERE id = ?").run(new Date(Date.now() - DAY).toISOString(), old.id);
    await Promise.all([queueVerification(env, { caId: old.id }), queueVerification(env, { caId: old.id })]);
    expect(log().filter(e => e.check_type === "certificate_expired")).toHaveLength(1);
  });

  it("logs and counts a failed check of a CA promoted while it was being checked", async () => {
    const ca = await dueCA();
    db.raw.prepare(`UPDATE certificate_authorities SET status = 'probationary', created_at = ?, last_check_at = ?,
      successful_verification_count = 30 WHERE id = ?`)
      .run(new Date(Date.now() - 8 * DAY).toISOString(), new Date(Date.now() - 6 * HOUR).toISOString(), ca.id);
    vi.mocked(verifyDNSTXT).mockImplementationOnce(async () => {
      await promoteEligibleCertificates(env);
      return { success: false, error: "TXT record not found", resolverResults: [] } as any;
    });
    await queueVerification(env, { caId: ca.id });
    expect(log().map(e => e.check_type)).toEqual(["certificate_promoted", "dns"]);
    expect(row(ca.id)).toMatchObject({ status: "active", consecutive_failures: 1 });
  });

  it.each([
    ["was revoked", "status = 'revoked'"],
    ["got other DNS constraints", `name_constraints_dns = '["other.example"]'`],
    ["got other IP constraints", `name_constraints_ip = '["192.0.2.0/24"]'`]
  ])("logs nothing for a CA that %s during the check", async (_, change) => {
    const ca = await dueCA();
    vi.mocked(verifyDNSTXT).mockImplementationOnce(async (d: string) => {
      db.raw.exec(`UPDATE certificate_authorities SET ${change}`);
      return dnsOK(d) as any;
    });
    const before = row(ca.id).last_check_at;
    await queueVerification(env, { caId: ca.id });
    expect(log()).toEqual([]);
    expect(row(ca.id)).toMatchObject({ successful_verification_count: 0, last_check_at: before });   // still due if it needs a check
  });
});

describe("overdue checks", () => {
  const checkedHoursAgo = (id: number, hours: number) => db.raw.prepare("UPDATE certificate_authorities SET last_check_at = ? WHERE id = ?")
    .run(new Date(Date.now() - hours * HOUR).toISOString(), id);

  it("passes while every CA is checked on time, or is only just due", async () => {
    await expect(checkOverdueChecks(env)).resolves.toBeUndefined();
    checkedHoursAgo((await insertCA(db)).id, 24 + OVERDUE_GRACE_HOURS - 0.5);
    checkedHoursAgo((await insertCA(db, { status: "probationary", serial: "02" })).id, 6 + OVERDUE_GRACE_HOURS - 0.5);
    checkedHoursAgo((await insertCA(db, { status: "revoked", serial: "03" })).id, 1000);
    await expect(checkOverdueChecks(env)).resolves.toBeUndefined();
  });

  it("names the CAs that are late, each by its own interval", async () => {
    checkedHoursAgo((await insertCA(db)).id, 24 + 5);
    checkedHoursAgo((await insertCA(db, { status: "probationary", serial: "02" })).id, 6 + 3);
    await expect(checkOverdueChecks(env)).rejects.toThrow("2 CA(s) not checked on time: CA 1 (5.0 hours late), CA 2 (3.0 hours late)");
    for (let i = 3; i <= 7; i++) checkedHoursAgo((await insertCA(db, { serial: `1${i}` })).id, 48);
    await expect(checkOverdueChecks(env)).rejects.toThrow(/^7 CA\(s\).*CA 5 \(24\.0 hours late\), \.\.\.$/);
  });

  it("counts an immediate recheck from the log entry that scheduled it", async () => {
    const ca = await insertCA(db, { status: "probationary" });
    db.raw.prepare("UPDATE certificate_authorities SET last_check_at = ? WHERE id = ?").run(IMMEDIATE_RECHECK, ca.id);
    const scheduled = (hours: number) => appendAt(env, { caId: ca.id, checkType: "constraints_reevaluated", target: ca.subject,
      details: "corrected", checkedAt: new Date(Date.now() - hours * HOUR) });
    await expect(checkOverdueChecks(env)).rejects.toThrow(/CA 1/);   // nothing says since when: report it
    await scheduled(3);
    await expect(checkOverdueChecks(env)).rejects.toThrow("CA 1 (3.0 hours late)");
    await scheduled(0.25);
    await expect(checkOverdueChecks(env)).resolves.toBeUndefined();
  });

  it("fails the cron step for a CA whose queued check never completes", async () => {
    const ca = await dueCA();
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("offline"); }));
    await runCron({ ...env, VERIFY_QUEUE: { sendBatch: async () => {} } }, "*/30 * * * *");
    vi.unstubAllGlobals();
    const step = (name: string) => db.raw.prepare("SELECT * FROM cron_status WHERE step = ?").get(name) as any;
    expect(step("validate").consecutive_failures).toBe(0);
    expect(step("overdue checks")).toMatchObject({ consecutive_failures: 1, last_error: `1 CA(s) not checked on time: CA ${ca.id} (24.0 hours late)` });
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
