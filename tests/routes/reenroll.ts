import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, eligibleHistory, signingKeys, appendAt, TestCA } from "../helpers/log";
import { checkpointedEntries } from "../../src/trust/release";
import { probationRestart, replayStatus } from "../../src/trust/log-eligibility";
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
    expect(after).toMatchObject({ status: "active", reenrolled_from: old.id, ip_scope: "excluded",
                                  history_ca_ids: [r.body.ca_id, old.id] });
    expect(after.audit_log.some((e: any) => e.ca_id === old.id)).toBe(true);
    expect(after.inclusion_proof.leafIndex).toBe(log().length - 2);   // its certificate_reenrolled entry
    expect(after.eligibility_status.eligible_for_export).toBe(true);
    const listed = (await json("/api/certificates")).certificates.map((c: any) => c.id);
    expect(listed).toEqual([r.body.ca_id]);
  });

  it("starts probation over for a CA that hasn't finished it", async () => {
    // Back on probation (its constraints were re-evaluated), with checks to its name
    await appendAt(env, { caId: old.id, checkType: "constraints_reevaluated", target: old.subject,
      details: "Constraints corrected", checkedAt: new Date() });
    db.raw.prepare("UPDATE certificate_authorities SET status = 'probationary', successful_verification_count = 20 WHERE id = ?").run(old.id);

    const r = await reenroll(narrower);
    expect(r.status).toBe(201);
    expect(r.body.message).toBe(`CA ${old.id} re-enrolled as CA ${r.body.ca_id}, keeping its status (probationary) and history; ` +
      "it was still probationary, so probation starts over (7 days and 28 checks)");
    expect(ca(r.body.ca_id)).toMatchObject({ status: "probationary", successful_verification_count: 0 });
    const reenrolled = log().find(e => e.check_type === "certificate_reenrolled");
    expect(reenrolled.details).toMatch(/\. It was still probationary, so probation starts over$/);

    // The log rules restart probation at that entry, and the API reports it
    await createCheckpoint(env);
    const entries = await checkpointedEntries(env, r.body.ca_id, 1e9);
    expect(replayStatus(entries)).toBe("probationary");
    expect(probationRestart(entries)?.check_type).toBe("certificate_reenrolled");
    const details = await json(`/api/certificate/${r.body.ca_id}`);
    expect(details.probation_started_at).toBe(probationRestart(entries)!.checked_at);
    expect(details.probation_started_at).not.toBe(details.first_seen);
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
    expect((await json(`/api/certificate/${second.body.ca_id}`)).history_ca_ids).toEqual([second.body.ca_id, first.body.ca_id, old.id]);
  });
});

async function upload(pem: string) {
  const form = new FormData();
  form.append("certificate", new File([pem], "ca.pem"));
  const res = await worker.fetch(new Request("https://x/api/upload", { method: "POST", body: form }), env);
  return { status: res.status, body: await res.json() as any };
}

describe("/api/upload recognizes a reissued certificate", () => {
  it("re-enrolls the CA with the same key, keeping its status and history", async () => {
    const r = await upload(narrower);
    expect(r.status).toBe(201);
    expect(r.body).toMatchObject({ success: true, reenrolled: true, adopted: false, replaces: old.id });
    expect(r.body.message).toMatch(new RegExp(`^CA ${old.id} re-enrolled as CA ${r.body.ca_id}, keeping its status \\(active\\)`));
    expect(ca(r.body.ca_id)).toMatchObject({ status: "active" });
    expect(ca(old.id).superseded_by).toBe(r.body.ca_id);
    expect(log().slice(-3).map(e => e.check_type)).toEqual(["certificate_superseded", "certificate_reenrolled", "dns"]);
    expect(verifyDNSTXT).toHaveBeenCalledTimes(1);
    await createCheckpoint(env);
    expect((await json("/api/certificates")).certificates.map((c: any) => c.id)).toEqual([r.body.ca_id]);
  });

  it("refuses a reissue that grants more, without enrolling it", async () => {
    const wider = await makeCA([{ dns: "example.com" }, { dns: "other.test" }], [V4_ALL, V6_ALL], { serialNumber: "0c" });
    const r = await upload(wider);
    expect(r.status).toBe(400);
    expect(r.body.error).toMatch(new RegExp(`^This certificate has the key of CA ${old.id}, so it can only replace`));
    expect(r.body.broadenings).toEqual(['permitted DNS name "other.test" was not permitted before']);
    expect(db.raw.prepare("SELECT COUNT(*) AS n FROM certificate_authorities").get()).toEqual({ n: 1 });
  });

  it("leaves a certificate with a new key to a normal enrollment", async () => {
    const rsa = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { rsaBits: 3072 });
    const r = await upload(rsa);
    expect(r.status).toBe(201);
    expect(r.body.reenrolled).toBeUndefined();
    expect(ca(old.id).superseded_by).toBeNull();
  });
});

describe("a reissued certificate enrolled as a new CA", () => {
  /** Enroll `pem` as a CA of its own, the way uploads did before they recognized reissues. */
  async function uploadedSeparately(pem: string): Promise<number> {
    db.raw.prepare("UPDATE certificate_authorities SET status = 'revoked' WHERE id = ?").run(old.id);
    const r = await upload(pem);
    db.raw.prepare("UPDATE certificate_authorities SET status = 'active' WHERE id = ?").run(old.id);
    expect(r.status).toBe(201);
    expect(r.body.reenrolled).toBeUndefined();
    return (db.raw.prepare("SELECT id FROM certificate_authorities WHERE fingerprint_sha512 = ?").get(r.body.fingerprint) as any).id;
  }

  it("is adopted by uploading it again", async () => {
    const dup = await uploadedSeparately(narrower);
    const r = await upload(narrower);
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ success: true, reenrolled: true, adopted: true, ca_id: dup, replaces: old.id });
    expect(ca(dup).status).toBe("active");
    expect(ca(old.id).superseded_by).toBe(dup);
    // ...once: now it is simply a CA that exists
    expect(await upload(narrower)).toEqual({ status: 409, body: { error: "Certificate already exists in the trust store" } });
  });

  it("makes a further upload with the key ambiguous, and leaves it to /api/reenroll", async () => {
    const dup = await uploadedSeparately(narrower);
    const again = await makeCA([{ dns: "www.example.com" }], [V4_ALL, V6_ALL], { serialNumber: "0b" });
    const r = await upload(again);
    expect(r).toEqual({ status: 409, body: { error: `CAs ${old.id}, ${dup} all use this key, so it isn't clear which one ` +
      "this certificate replaces. Re-enroll one of them: POST /api/reenroll with certificate and ca_id." } });
  });

  it("can't be adopted by an upload once it has a history of its own", async () => {
    const dup = await uploadedSeparately(narrower);
    db.raw.prepare("UPDATE certificate_authorities SET status = 'active' WHERE id = ?").run(dup);
    expect((await upload(narrower)).status).toBe(409);
    expect(ca(old.id).superseded_by).toBeNull();
  });

  it("is adopted by re-enrolling the old CA into it, keeping the old CA's status and history", async () => {
    const dup = await uploadedSeparately(narrower);
    expect(ca(dup)).toMatchObject({ status: "probationary" });
    db.raw.prepare("UPDATE certificate_authorities SET successful_verification_count = 1 WHERE id = ?").run(dup);

    const r = await reenroll(narrower);
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ success: true, adopted: true, ca_id: dup, replaces: old.id });
    expect(ca(dup)).toMatchObject({ status: "active", successful_verification_count: ca(old.id).successful_verification_count + 1 });
    expect(ca(old.id).superseded_by).toBe(dup);
    expect(db.raw.prepare("SELECT COUNT(*) AS n FROM certificate_authorities").get()).toEqual({ n: 2 });
    expect(log().slice(-3).map(e => [e.ca_id, e.check_type])).toEqual([
      [old.id, "certificate_superseded"], [dup, "certificate_reenrolled"], [dup, "dns"]
    ]);

    await createCheckpoint(env);
    const after = await json(`/api/certificate/${dup}`);
    expect(after).toMatchObject({ status: "active", reenrolled_from: old.id });
    expect(after.eligibility_status.eligible_for_export).toBe(true);
    expect((await json("/api/certificates")).certificates.map((c: any) => c.id)).toEqual([dup]);

    // Its page shows the whole history: the original CA's entries, its first enrollment, all its checks
    const all = db.raw.prepare("SELECT * FROM verification_log WHERE ca_id IN (?, ?) ORDER BY tree_position DESC").all(dup, old.id) as any[];
    expect(after.history_ca_ids).toEqual([dup, old.id]);
    expect(after.audit_log.map((e: any) => e.tree_position)).toEqual(all.map(e => e.tree_position));
    const originalAdded = all.filter(e => e.check_type === "certificate_added" && e.ca_id === old.id)[0];
    expect(after.first_seen).toBe(originalAdded.checked_at);
    expect(after.total_successful_verifications).toBe(all.filter(e => e.check_type === "dns" && e.success === 1).length);
    expect(after.total_successful_verifications).toBeGreaterThan(28);
    const reenrolled = all.find(e => e.check_type === "certificate_reenrolled")!;
    expect(after.inclusion_proof.leafIndex).toBe(reenrolled.tree_position);
    const audit = await json(`/api/certificate/${dup}/audit`);
    expect(audit).toMatchObject({ ca_id: dup, history_ca_ids: [dup, old.id], total: all.length });
    const paged = await json(`/api/audit?ca_id=${dup}&limit=5`);
    expect(paged.pagination.total).toBe(all.length);
    expect(paged.logs.map((e: any) => e.tree_position)).toEqual(all.slice(0, 5).map(e => e.tree_position));
    // The original's page is its own
    expect((await json(`/api/certificate/${old.id}`)).history_ca_ids).toEqual([old.id]);
    const rel = (await publishLatestRelease(env))!;
    expect(rel.manifest.certificates.map(c => c.ca_id)).toEqual([dup]);
    expect((await verifyRelease(rel, env.SIGNING_PUBLIC_KEY)).valid).toBe(true);
  });

  it("starts probation over when a probationary CA is re-enrolled into an adopted one", async () => {
    const dup = await uploadedSeparately(narrower);
    db.raw.prepare("UPDATE certificate_authorities SET successful_verification_count = 3 WHERE id = ?").run(dup);
    db.raw.prepare("UPDATE certificate_authorities SET status = 'probationary' WHERE id = ?").run(old.id);
    const r = await reenroll(narrower);
    expect(r.status).toBe(200);
    expect(ca(dup)).toMatchObject({ status: "probationary", successful_verification_count: 0 });
  });

  it("can't be adopted once it has a history of its own", async () => {
    const dup = await uploadedSeparately(narrower);
    db.raw.prepare("UPDATE certificate_authorities SET status = 'active' WHERE id = ?").run(dup);
    expect((await reenroll(narrower)).body.error).toBe(
      `Certificate already exists in the trust store as CA ${dup}, which can't be adopted: it is active, and only a probationary CA can be adopted`);
    db.raw.prepare("UPDATE certificate_authorities SET status = 'probationary', superseded_by = ? WHERE id = ?").run(old.id, dup);
    expect((await reenroll(narrower)).body.error).toMatch(new RegExp(`can't be adopted: it was itself re-enrolled as CA ${old.id}$`));
    expect(ca(old.id).superseded_by).toBeNull();
  });

  it("is refused if the adopted CA changes during the re-enrollment", async () => {
    const dup = await uploadedSeparately(narrower);
    vi.mocked(verifyDNSTXT).mockImplementation(async (d: string) => {
      db.raw.prepare("UPDATE certificate_authorities SET status = 'revoked' WHERE id = ?").run(dup);
      return { success: true, domain: d, resolverResults: [] } as any;
    });
    expect(await reenroll(narrower)).toEqual({ status: 409, body: { error: `CA ${dup} changed while re-enrolling; try again` } });
    expect(ca(old.id).superseded_by).toBeNull();
  });

  it("is refused if the certificate is uploaded during the re-enrollment", async () => {
    vi.mocked(verifyDNSTXT).mockImplementation(async (d: string) => {
      const p = await parseCertificate(narrower);
      db.raw.prepare(`INSERT INTO certificate_authorities (fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number,
        not_before, not_after, pem_data, name_constraints_dns, name_constraints_ip, verified_at, last_check_at, status)
        VALUES (?, ?, 'CN=x', 'CN=x', '0a', 'x', 'x', ?, '[]', '[]', 'x', 'x', 'probationary')`)
        .run(p.fingerprint_sha512, p.fingerprint_sha256, narrower);
      return { success: true, domain: d, resolverResults: [] } as any;
    });
    expect(await reenroll(narrower)).toEqual({ status: 409, body: { error: "Certificate already exists in the trust store" } });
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
  it("without a form, as an upload is", async () => {
    for (const path of ["reenroll", "upload"]) {
      const r = await worker.fetch(new Request(`https://x/api/${path}`, { method: "POST", body: "{}", headers: { "Content-Type": "application/json" } }), env);
      expect(r.status, path).toBe(400);
      expect(await r.json()).toEqual({ error: 'Send a multipart/form-data body with the field "certificate"' });
    }
  });

  it("once a CA has been re-enrolled 32 times", async () => {
    // `old` replaced 31 times: the last CA of the chain can be replaced once more
    let last = old;
    for (let i = 1; i <= 31; i++) {
      const next = await insertCA(db, { dns: "example.com", serial: (0x100 + i).toString(16).padStart(4, "0") });
      db.raw.prepare("UPDATE certificate_authorities SET superseded_by = ?, status = 'revoked' WHERE id = ?").run(next.id, last.id);
      await appendAt(env, { caId: next.id, checkType: "certificate_reenrolled", target: "CN=x", checkedAt: new Date(), details:
        `Re-enrolled from CA ${last.id} (fingerprint sha256 ${last.fingerprint_sha256}). Fingerprint: ${next.fingerprint_sha256}` });
      last = next;
    }
    const r = await reenroll(narrower, last.id);
    expect(r.status).toBeLessThan(300);
    const again = await reenroll(await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { serialNumber: "0b" }), ca(last.id).superseded_by);
    expect(again.status).toBe(409);
    expect(again.body.error).toMatch(/has been re-enrolled 32 times, the most a CA can be/);
  });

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
    expect(await reenroll(narrower)).toEqual({ status: 409, body: {
      error: "Certificate already exists in the trust store as CA 2, which can't be adopted: its log history isn't a single enrollment" } });
  });

  it("with a different key", async () => {
    const rsa = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { rsaBits: 3072 });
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

  it("when the old certificate no longer meets the policy, so there is nothing to compare with", async () => {
    // As one enrolled before the policy changed: not marked critical
    const lax = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { critical: false });
    db.raw.prepare("UPDATE certificate_authorities SET pem_data = ? WHERE id = ?").run(lax, old.id);
    const r = await reenroll(narrower);
    expect(r.status).toBe(409);
    expect(r.body.error).toMatch(new RegExp(`^The certificate of CA ${old.id} no longer meets the trust store's policy, so it can't be replaced: Name Constraints extension must be marked critical`));
    expect((await upload(narrower)).status).toBe(409);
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
