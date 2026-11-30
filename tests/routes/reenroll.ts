import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, eligibleHistory, signingKeys, TestCA } from "../helpers/log";
import { makeCA, V4_ALL, V6_ALL } from "../helpers/certs";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { publishLatestRelease, verifyRelease } from "../../src/trust/release";
import { runValidator } from "../../src/jobs/validator";
import { verifyDNSTXT, verifyWHOIS } from "../../src/verification";
import worker from "../../src/index";
import { parseCertificate } from "../../src/certificate";

vi.mock("../../src/verification", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/verification")>();
  return { ...real, verifyDNSTXT: vi.fn(), verifyWHOIS: vi.fn() };
});

// Re-enrollment: same key, narrower constraints, history kept.

let db: ReturnType<typeof createTestD1>;
let env: any;
let old: TestCA;
let narrower: string;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  vi.mocked(verifyDNSTXT).mockReset().mockImplementation(async (d: string) => ({ success: true, domain: d, resolverResults: [] }) as any);
  vi.mocked(verifyWHOIS).mockReset().mockImplementation(async (r: string) => ({ success: true, ip: r }) as any);
  // An active CA that left IP addresses unconstrained...
  old = await insertCA(db, { dns: "example.com", excluded: [] });
  await eligibleHistory(env, old);
  await createCheckpoint(env);
  // ...reissued with the same key (the test helper signs every CA with one key), excluding them
  narrower = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { serialNumber: "0a" });
});
afterEach(() => { vi.restoreAllMocks(); });

async function reenroll(pem: string | null, caId: string | number = old.id) {
  const form = new FormData();
  if (pem !== null) form.append("certificate", new File([pem], "ca.pem"));
  form.append("ca_id", String(caId));
  const res = await worker.fetch(new Request("https://x/api/reenroll", { method: "POST", body: form }), env);
  return { status: res.status, body: await res.json() as any };
}
const ca = (id: number) => db.raw.prepare("SELECT * FROM certificate_authorities WHERE id = ?").get(id) as any;
const log = () => db.raw.prepare("SELECT ca_id, check_type, details FROM verification_log ORDER BY tree_position").all() as any[];
const json = async (path: string) => (await worker.fetch(new Request(`https://x${path}`), env)).json() as Promise<any>;

describe("re-enrollment", () => {
  it("replaces the certificate and keeps the CA's status and history", async () => {
    const r = await reenroll(narrower);
    expect(r.status).toBe(201);
    expect(r.body).toMatchObject({ success: true, replaces: old.id });
    const next = ca(r.body.ca_id);
    expect(next).toMatchObject({ status: "active", successful_verification_count: ca(old.id).successful_verification_count });
    expect(ca(old.id).superseded_by).toBe(r.body.ca_id);

    const tail = log().slice(-3);
    expect(tail.map(e => [e.ca_id, e.check_type])).toEqual([
      [old.id, "certificate_superseded"], [r.body.ca_id, "certificate_reenrolled"], [r.body.ca_id, "dns"]
    ]);
    expect(tail[1].details).toMatch(new RegExp(`^Re-enrolled from CA ${old.id} \\(fingerprint sha256 ${old.fingerprint_sha256}\\)\\. `));

    // The API shows both sides (eligibility once a checkpoint covers the new entries)
    await createCheckpoint(env);
    const before = await json(`/api/certificate/${old.id}`);
    expect(before).toMatchObject({ status: "superseded", superseded_by: r.body.ca_id });
    const after = await json(`/api/certificate/${r.body.ca_id}`);
    expect(after).toMatchObject({ status: "active", reenrolled_from: old.id, ip_scope: "excluded" });
    expect(after.eligibility_status.eligible_for_export).toBe(true);
    const listed = (await json("/api/certificates")).certificates.map((c: any) => c.id);
    expect(listed).toEqual([r.body.ca_id]);
  });

  it("puts the new certificate in the next release, with its predecessor's history as evidence", async () => {
    const r = await reenroll(narrower);
    await createCheckpoint(env);
    const rel = (await publishLatestRelease(env))!;
    expect(rel.manifest.certificates.map(c => c.ca_id)).toEqual([r.body.ca_id]);
    expect(rel.manifest.certificates[0].ip_scope).toBe("excluded");
    const ids = new Set(rel.evidence[0].entries.map(e => e.ca_id));
    expect(ids).toEqual(new Set([old.id, r.body.ca_id]));
    expect((await verifyRelease(rel, env.SIGNING_PUBLIC_KEY)).valid).toBe(true);
    // Evidence from an unrelated CA is still refused
    const other = JSON.parse(JSON.stringify(rel));
    other.evidence[0].entries[0].ca_id = 999;
    expect((await verifyRelease(other, env.SIGNING_PUBLIC_KEY)).errors.join()).toMatch(/is for another CA/);
  });

  it("stops checking the old certificate", async () => {
    await reenroll(narrower);
    db.raw.prepare("UPDATE certificate_authorities SET last_check_at = '2000-01-01T00:00:00.000Z'").run();
    vi.mocked(verifyDNSTXT).mockClear();
    await runValidator(env);
    expect(verifyDNSTXT).toHaveBeenCalledTimes(1);          // only the new one
  });

  it("can re-enroll again, carrying the whole history", async () => {
    const first = await reenroll(narrower);
    const again = await makeCA([{ dns: "www.example.com" }], [V4_ALL, V6_ALL], { serialNumber: "0b" });
    expect((await reenroll(again, old.id)).status).toBe(409);       // the old one is already replaced
    const second = await reenroll(again, first.body.ca_id);
    expect(second.status).toBe(201);
    await createCheckpoint(env);
    const rel = (await publishLatestRelease(env))!;
    expect(rel.manifest.certificates.map(c => c.ca_id)).toEqual([second.body.ca_id]);
    expect(new Set(rel.evidence[0].entries.map(e => e.ca_id))).toEqual(new Set([old.id, first.body.ca_id, second.body.ca_id]));
  });
});

describe("re-enrollment with IP ranges", () => {
  it("verifies each permitted range again, by RDAP", async () => {
    const range = { ip: [192, 0, 2, 0, 255, 255, 255, 0] };
    const withIP = await insertCA(db, { dns: "ip.example", serial: "20", permitted: [range], excluded: [V6_ALL] });
    await eligibleHistory(env, withIP);
    db.raw.prepare("UPDATE certificate_authorities SET successful_verification_count = NULL WHERE id = ?").run(withIP.id);
    const pem = await makeCA([{ dns: "ip.example" }, range], [V6_ALL, { dns: "x.ip.example" }], { serialNumber: "21" });
    const r = await reenroll(pem, withIP.id);
    expect(r.status).toBe(201);
    expect(verifyWHOIS).toHaveBeenCalledWith("192.0.2.0/24", expect.any(String));
    expect(log().slice(-1)[0]).toMatchObject({ check_type: "whois" });
    expect(ca(r.body.ca_id).successful_verification_count).toBe(0);
  });
});

describe("re-enrollment is refused", () => {
  it("without a valid CA id, or for an unknown, revoked or replaced CA", async () => {
    const form = new FormData();
    form.append("certificate", new File([narrower], "ca.pem"));
    const res = await worker.fetch(new Request("https://x/api/reenroll", { method: "POST", body: form }), env);
    expect(res.status).toBe(400);
    expect((await reenroll(narrower, "x")).status).toBe(400);
    expect((await reenroll(narrower, 999)).status).toBe(404);
    db.raw.prepare("UPDATE certificate_authorities SET status = 'revoked' WHERE id = ?").run(old.id);
    expect((await reenroll(narrower)).body.error).toMatch(/Only an active or probationary CA can re-enroll \(CA \d+ is revoked\)/);
  });

  it("for the same certificate, a certificate that can't be read, or one that's already a CA", async () => {
    expect((await reenroll(old.pem)).body.error).toBe("This is the certificate the CA already has");
    expect((await reenroll(null)).status).toBe(400);
    // `narrower` is already enrolled as a CA of its own
    const p = await parseCertificate(narrower);
    db.raw.prepare(`INSERT INTO certificate_authorities (fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number,
      not_before, not_after, pem_data, name_constraints_dns, name_constraints_ip, verified_at, last_check_at, status)
      VALUES (?, ?, 'CN=x', 'CN=x', '0a', 'x', 'x', ?, '[]', '[]', 'x', 'x', 'probationary')`)
      .run(p.fingerprint_sha512, p.fingerprint_sha256, narrower);
    expect(await reenroll(narrower)).toEqual({ status: 409, body: { error: "Certificate already exists in the trust store" } });
  });

  it("with a different key", async () => {
    const rsa = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { rsaBits: 2048 });
    const r = await reenroll(rsa);
    expect(r).toEqual({ status: 400, body: { error: "The new certificate must use the same key as the one it replaces" } });
  });

  it("when the new certificate grants more", async () => {
    const wider = await makeCA([{ dns: "example.com" }, { dns: "other.test" }], [V4_ALL, V6_ALL], { serialNumber: "0c" });
    const r = await reenroll(wider);
    expect(r.status).toBe(400);
    expect(r.body.broadenings).toEqual(['permitted DNS name "other.test" was not permitted before']);
    expect(ca(old.id).superseded_by).toBeNull();
  });

  it("when its domains don't verify", async () => {
    vi.mocked(verifyDNSTXT).mockResolvedValue({ success: false, error: "TXT record not found", resolverResults: [] } as any);
    const r = await reenroll(narrower);
    expect(r.status).toBe(400);
    expect(r.body.error).toMatch(/^DNS verification failed for example\.com/);
  });

  it("when another re-enrollment wins the race", async () => {
    const rival = await insertCA(db, { dns: "example.com", serial: "0d" });
    vi.mocked(verifyDNSTXT).mockImplementation(async (d: string) => {
      db.raw.prepare("UPDATE certificate_authorities SET superseded_by = ? WHERE id = ?").run(rival.id, old.id);
      return { success: true, domain: d, resolverResults: [] } as any;
    });
    const r = await reenroll(narrower);
    expect(r).toEqual({ status: 409, body: { error: `CA ${old.id} changed while re-enrolling; try again` } });
    // ...or a revocation does
    db.raw.prepare("UPDATE certificate_authorities SET superseded_by = NULL WHERE id = ?").run(old.id);
    vi.mocked(verifyDNSTXT).mockImplementation(async (d: string) => {
      db.raw.prepare("UPDATE certificate_authorities SET status = 'revoked' WHERE id = ?").run(old.id);
      return { success: true, domain: d, resolverResults: [] } as any;
    });
    expect((await reenroll(narrower)).status).toBe(409);
  });

  it("with a server error, not a partial re-enrollment, when storing fails", async () => {
    vi.mocked(verifyDNSTXT).mockImplementation(async (d: string) => {
      db.raw.exec("DROP TABLE verification_evidence");
      return { success: true, domain: d, resolverResults: [] } as any;
    });
    expect((await reenroll(narrower)).status).toBe(500);
    expect(ca(old.id).superseded_by).toBeNull();
    expect(log().some(e => e.check_type === "certificate_superseded")).toBe(false);
  });

  it("is rate limited like uploads", async () => {
    db.raw.prepare("CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, window_start INTEGER NOT NULL, count INTEGER NOT NULL)").run();
    db.raw.prepare("UPDATE rate_limits SET count = 1000").run();
    const { checkRateLimit } = await import("../../src/utils");
    for (let i = 0; i < 20; i++) await checkRateLimit(env, "unknown");
    expect((await reenroll(narrower)).status).toBe(429);
  });
});
