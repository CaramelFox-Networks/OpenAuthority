import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, appendAt, TestCA } from "../helpers/log";
import { handleUpload, handleGetCertificateDetails } from "../../src/routes/certificates";
import { handlePrecheck } from "../../src/routes/precheck";
import { promoteEligibleCertificates } from "../../src/jobs/ca-promotion";
import { replayStatus } from "../../src/trust/log-eligibility";
import { REEVALUATION_REVOCATION_PREFIX } from "../../src/jobs/reevaluate-constraints";
import { verifyDNSTXT, verifyWHOIS } from "../../src/verification";

vi.mock("../../src/verification", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/verification")>();
  return { ...real, verifyDNSTXT: vi.fn(), verifyWHOIS: vi.fn() };
});

let db: ReturnType<typeof createTestD1>;
let env: any;
const DAY = 86400_000;

beforeEach(() => {
  db = createTestD1();
  env = { DB: db };
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  vi.mocked(verifyDNSTXT).mockReset().mockImplementation(async (d: string) => ({ success: true, domain: d, resolverResults: [] }) as any);
  vi.mocked(verifyWHOIS).mockReset().mockImplementation(async (r: string) => ({ success: true, ip: r }) as any);
});
afterEach(() => { vi.restoreAllMocks(); vi.useRealTimers(); });

const form = (pem: string) => {
  const f = new FormData();
  f.append("certificate", new File([pem], "ca.pem"));
  return f;
};
async function upload(pem: string) {
  const res = await handleUpload(new Request("https://x/api/upload", { method: "POST", body: form(pem),
    headers: { "CF-Connecting-IP": "192.0.2.1" } }), env, {});
  return { status: res.status, headers: res.headers, body: await res.json() as any };
}
async function precheck(pem: string) {
  const res = await handlePrecheck(new Request("https://x/api/precheck", { method: "POST", body: form(pem),
    headers: { "CF-Connecting-IP": "192.0.2.1" } }), env, {});
  return await res.json() as any;
}
const row = (id: number) => db.raw.prepare("SELECT * FROM certificate_authorities WHERE id = ?").get(id) as any;
const entries = (id: number) => db.raw.prepare("SELECT * FROM verification_log WHERE ca_id = ? ORDER BY tree_position").all(id) as any[];

/** A CA enrolled 30 days ago and revoked by the validator after three failed checks. */
async function revokedForFailures(details = "Certificate revoked after 3 consecutive verification failures. Last error: SERVFAIL"): Promise<TestCA> {
  const ca = await insertCA(db, { status: "revoked" });
  const created = new Date(Date.now() - 30 * DAY);
  db.raw.prepare("UPDATE certificate_authorities SET created_at = ?, consecutive_failures = 3, successful_verification_count = 90 WHERE id = ?")
    .run(created.toISOString(), ca.id);
  await appendAt(env, { caId: ca.id, checkType: "certificate_added", target: ca.subject,
    details: `Certificate added. Fingerprint: ${ca.fingerprint_sha256}`, checkedAt: created });
  await appendAt(env, { caId: ca.id, checkType: "certificate_promoted", target: ca.subject, details: "Promoted",
    checkedAt: new Date(created.getTime() + 8 * DAY) });
  await appendAt(env, { caId: ca.id, checkType: "certificate_revoked", target: ca.subject, success: false, details,
    checkedAt: new Date(Date.now() - DAY) });
  return ca;
}

describe("uploading a CA revoked for failed checks again", () => {
  it("runs the checks again and reinstates it on probation", async () => {
    const ca = await revokedForFailures();
    const revocation = entries(ca.id).at(-1).id;
    const r = await upload(ca.pem);
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ success: true, reinstated: ca.id, fingerprint: ca.fingerprint_sha512,
      verifications: { dns: [{ domain: "example.com", success: true }], ip: [] } });
    expect(r.body.message).toBe(`CA ${ca.id} passed every check again and is reinstated on probation for 7 days`);
    expect(r.headers.get("X-RateLimit-Remaining")).toBe("4");
    expect(verifyDNSTXT).toHaveBeenCalledWith("example.com", ca.fingerprint_sha512);

    expect(row(ca.id)).toMatchObject({ status: "probationary", consecutive_failures: 0, successful_verification_count: 0 });
    const log = entries(ca.id);
    expect(log.slice(-2).map(e => e.check_type)).toEqual(["certificate_reinstated", "dns"]);
    expect(log.at(-2).details).toBe(
      `Certificate reinstated after a new round of verification: it was revoked for failed checks (audit entry ${revocation}) ` +
      `and passed every check again when its certificate was uploaded. Restored status: probationary (probation starts over). ` +
      `Fingerprint: ${ca.fingerprint_sha256}`);
    expect(log.at(-1).details).toMatch(/^Verification passed on re-upload \[evidence sha256:[0-9a-f]{64}\]$/);
    expect(db.raw.prepare("SELECT COUNT(*) AS n FROM verification_evidence WHERE ca_id = ?").get(ca.id)).toEqual({ n: 1 });
    expect(replayStatus(log)).toBe("probationary");

    // Back to a normal CA: uploading it once more is a duplicate
    expect((await upload(ca.pem)).status).toBe(409);
  });

  it("records RDAP checks for permitted IP ranges", async () => {
    const ca = await insertCA(db, { status: "revoked", dns: "ip.example", permitted: [{ ip: [192, 0, 2, 0, 255, 255, 255, 0] }] });
    await appendAt(env, { caId: ca.id, checkType: "certificate_revoked", target: ca.subject, success: false,
      details: "Certificate revoked after 3 consecutive verification failures. Last error: RDAP timeout", checkedAt: new Date() });
    const r = await upload(ca.pem);
    expect(r.status).toBe(200);
    expect(r.body.verifications.ip).toEqual([{ ip: "192.0.2.0/24", success: true }]);
    expect(entries(ca.id).at(-1)).toMatchObject({ check_type: "whois", target: "192.0.2.0/24", success: 1 });
  });

  it("leaves it revoked, and logs nothing, if a check still fails", async () => {
    const ca = await revokedForFailures();
    const before = entries(ca.id).length;
    vi.mocked(verifyDNSTXT).mockResolvedValue({ success: false, error: "TXT record not found", resolverResults: [] } as any);
    const r = await upload(ca.pem);
    expect(r.status).toBe(400);
    expect(r.body.error).toBe("DNS verification failed for example.com: TXT record not found");
    expect(row(ca.id).status).toBe("revoked");
    expect(entries(ca.id)).toHaveLength(before);
  });

  it("applies REQUIRE_DNSSEC_FOR_NEW_CAS, as for a new CA", async () => {
    const ca = await revokedForFailures();
    env.REQUIRE_DNSSEC_FOR_NEW_CAS = "true";
    vi.mocked(verifyDNSTXT).mockResolvedValue({ success: true, resolverResults: [], dnssec: { status: "weak" } } as any);
    expect((await upload(ca.pem)).body.error).toMatch(/^DNSSEC required: example\.com is not DNSSEC-proven \(weak\)/);
    expect(row(ca.id).status).toBe("revoked");
  });

  it("refuses a CA revoked by the policy re-evaluation, which reinstates it itself", async () => {
    const ca = await revokedForFailures(`${REEVALUATION_REVOCATION_PREFIX}key not accepted`);
    const r = await upload(ca.pem);
    expect(r.status).toBe(409);
    expect(r.body.error).toBe(`Certificate already exists in the trust store as CA ${ca.id}, which is revoked and can't be ` +
      "re-verified: it was revoked by the key or name constraint policy, not for failed checks; it is reinstated automatically if the policy allows it");
    expect(verifyDNSTXT).not.toHaveBeenCalled();
  });

  it("refuses a revoked CA whose latest status event isn't a revocation for failed checks", async () => {
    const ca = await revokedForFailures();
    await appendAt(env, { caId: ca.id, checkType: "certificate_reinstated", target: ca.subject, details: "Reinstated",
      checkedAt: new Date() });
    const bare = await insertCA(db, { status: "revoked", dns: "bare.example", serial: "02" });
    for (const c of [ca, bare]) {
      const r = await upload(c.pem);
      expect(r.status).toBe(409);
      expect(r.body.error).toMatch(/can't be re-verified: it wasn't revoked for failed checks$/);
    }
  });

  it("refuses if the CA changed while its checks ran", async () => {
    const ca = await revokedForFailures();
    vi.mocked(verifyDNSTXT).mockImplementation(async () => {
      db.raw.prepare("UPDATE certificate_authorities SET status = 'probationary' WHERE id = ?").run(ca.id);
      return { success: true, resolverResults: [] } as any;
    });
    const r = await upload(ca.pem);
    expect(r.status).toBe(409);
    expect(r.body.error).toBe(`CA ${ca.id} can't be re-verified: it is probationary`);
  });

  it("refuses if the CA was removed while its checks ran", async () => {
    const ca = await revokedForFailures();
    vi.mocked(verifyDNSTXT).mockImplementation(async () => {
      db.raw.exec("PRAGMA foreign_keys = OFF");
      db.raw.prepare("DELETE FROM certificate_authorities WHERE id = ?").run(ca.id);
      return { success: true, resolverResults: [] } as any;
    });
    expect((await upload(ca.pem)).body.error).toBe(`CA ${ca.id} can't be re-verified: it no longer exists`);
  });

  it("passes on other errors", async () => {
    const ca = await revokedForFailures();
    const batch = env.DB.batch.bind(env.DB);
    vi.spyOn(env.DB, "batch").mockImplementation(async (s: any) => {
      if (vi.mocked(verifyDNSTXT).mock.calls.length) throw new Error("D1 down");
      return batch(s);
    });
    await expect(upload(ca.pem)).rejects.toThrow(/D1 down/);
  });
});

describe("pre-check of a revoked CA", () => {
  it("says an upload would re-verify a CA revoked for failed checks", async () => {
    const ca = await revokedForFailures();
    const report = await precheck(ca.pem);
    expect(report).toMatchObject({ ok: true, outcome: "reinstatement", reinstates: ca.id });
    expect(report.reenrolls).toBeUndefined();
    expect(report.checks.find((c: any) => c.check === "trust-store")).toEqual({ check: "trust-store", status: "pass",
      message: `This certificate is CA ${ca.id}, revoked after failed checks. Uploading it again runs the checks again and, ` +
               "if they all pass, reinstates it on probation (which starts over)." });
    vi.mocked(verifyDNSTXT).mockResolvedValue({ success: false, error: "TXT record not found", resolverResults: [] } as any);
    expect(await precheck(ca.pem)).toMatchObject({ ok: false, outcome: "rejected" });
  });

  it("explains why a CA revoked by policy can't be", async () => {
    const ca = await revokedForFailures(`${REEVALUATION_REVOCATION_PREFIX}key not accepted`);
    const report = await precheck(ca.pem);
    expect(report).toMatchObject({ ok: false, outcome: "rejected" });
    expect(report.checks.find((c: any) => c.check === "trust-store")).toMatchObject({ status: "fail",
      message: expect.stringMatching(new RegExp(`^This certificate is CA ${ca.id}, which is revoked and can't be re-verified: it was revoked by the key`)),
      fix: "Wait for the policy re-evaluation, or issue a new certificate that meets the policy." });
  });
});

describe("certificate details after reinstatement", () => {
  it("count probation from the reinstatement, not the enrollment", async () => {
    const ca = await revokedForFailures();
    const details = async () => (await handleGetCertificateDetails(env, String(ca.id), {})).json() as Promise<any>;
    const before = await details();
    expect(before.probation_started_at).toBe(before.first_seen);
    expect((await upload(ca.pem)).status).toBe(200);
    const after = await details();
    const reinstated = entries(ca.id).find(e => e.check_type === "certificate_reinstated");
    expect(after.probation_started_at).toBe(reinstated.checked_at);
    expect(after.first_seen).toBe(before.first_seen);
    expect(after.successful_verification_count).toBe(0);
  });
});

describe("promotion after reinstatement", () => {
  it("restarts probation from the reinstatement", async () => {
    const ca = await revokedForFailures();
    expect((await upload(ca.pem)).status).toBe(200);
    // Plenty of checks since, and enrolled 30 days ago: still in its new probation
    db.raw.prepare("UPDATE certificate_authorities SET successful_verification_count = 30 WHERE id = ?").run(ca.id);
    await promoteEligibleCertificates(env);
    expect(row(ca.id).status).toBe("probationary");

    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 7 * DAY + 60_000);
    db.raw.prepare("UPDATE certificate_authorities SET last_check_at = ? WHERE id = ?").run(new Date().toISOString(), ca.id);
    await promoteEligibleCertificates(env);
    expect(row(ca.id).status).toBe("active");
  });
});
