import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { makeCA, V4_ALL, V6_ALL } from "../helpers/certs";
import { insertCA, appendAt } from "../helpers/log";
import { handlePrecheck, PRECHECK_MAX_REQUESTS } from "../../src/routes/precheck";
import { handleCertificateRoutes } from "../../src/routes/certificates";
import { verifyDNSTXT, verifyWHOIS } from "../../src/verification";

vi.mock("../../src/verification", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/verification")>();
  return { ...real, verifyDNSTXT: vi.fn(), verifyWHOIS: vi.fn() };
});

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(() => {
  db = createTestD1();
  env = { DB: db };
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  vi.mocked(verifyDNSTXT).mockReset().mockImplementation(async (d: string) => ({ success: true, domain: d, resolverResults: [] }) as any);
  vi.mocked(verifyWHOIS).mockReset().mockImplementation(async (r: string) => ({ success: true, ip: r }) as any);
});
afterEach(() => { vi.restoreAllMocks(); vi.useRealTimers(); });

async function precheck(file: string | null, ip = "192.0.2.1") {
  const form = new FormData();
  if (file !== null) form.append("certificate", new File([file], "ca.pem"));
  const res = await handlePrecheck(new Request("https://x/api/precheck", { method: "POST", body: form,
    headers: { "CF-Connecting-IP": ip } }), env, {});
  return { status: res.status, headers: res.headers, body: await res.json() as any };
}
const caCount = () => (db.raw.prepare("SELECT COUNT(*) AS n FROM certificate_authorities").get() as any).n;
const logCount = () => (db.raw.prepare("SELECT COUNT(*) AS n FROM verification_log").get() as any).n;
const statuses = (body: any) => body.checks.map((c: any) => `${c.check}${c.target ? `:${c.target}` : ""}=${c.status}`);
const rsaCA = (permitted: any[], excluded = [V4_ALL, V6_ALL]) => makeCA(permitted, excluded, { rsaBits: 3072 });

describe("upload pre-check", () => {
  it("passes a certificate that would be enrolled, and stores nothing", async () => {
    const r = await precheck(await rsaCA([{ dns: "example.com" }, { dns: ".example.org" }]));
    expect(r.status).toBe(200);
    expect(r.headers.get("Cache-Control")).toBe("no-store");
    expect(r.body.ok).toBe(true);
    expect(r.body.outcome).toBe("new");
    expect(statuses(r.body)).toEqual([
      "parse=pass", "validity=pass", "trust-store=pass", "dns:example.com=pass", "dns:example.org=pass"
    ]);
    const fp = r.body.certificate.fingerprintSha512;
    expect(r.body.dnsRecords).toEqual([
      { domain: "example.com", names: ["_openauthority.example.com", "example.com"], type: "TXT", value: `openauthority-ca-sha512=${fp}` },
      { domain: "example.org", names: ["_openauthority.example.org", "example.org"], type: "TXT", value: `openauthority-ca-sha512=${fp}` }
    ]);
    expect(r.body.certificate.permittedDNS).toEqual(["example.com", ".example.org"]);
    expect(caCount()).toBe(0);
    expect(logCount()).toBe(0);
  });

  it("fails a reissue whose old certificate no longer meets the policy", async () => {
    const old = await insertCA(db, { dns: "example.com" });
    db.raw.prepare("UPDATE certificate_authorities SET pem_data = ? WHERE id = ?")
      .run(await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { critical: false }), old.id);
    const r = await precheck(await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { serialNumber: "0b" }));
    expect(r.status).toBe(200);
    expect(r.body.ok).toBe(false);
    expect(r.body.checks[2]).toMatchObject({ check: "trust-store", status: "fail",
      message: expect.stringMatching(/no longer meets the trust store's policy, so it can't be replaced/) });
  });

  it("is routed at POST /api/precheck", async () => {
    const form = new FormData();
    form.append("certificate", new File([await rsaCA([{ dns: "example.com" }])], "ca.pem"));
    const res = await handleCertificateRoutes(new Request("https://x/api/precheck", { method: "POST", body: form }), env, {});
    expect(res!.status).toBe(200);
  });

  it("reports every failure, not just the first, with how to fix it", async () => {
    vi.mocked(verifyDNSTXT).mockImplementation(async (d: string) =>
      (d === "example.com" ? { success: false, error: "No matching TXT record", resolverResults: [] }
                           : { success: true, resolverResults: [] }) as any);
    vi.mocked(verifyWHOIS).mockResolvedValue({ success: false, error: "not covered" } as any);
    const r = await precheck(await rsaCA([{ dns: "example.com" }, { dns: "-bad-.example" }, { dns: "example.net" },
                                          { ip: [192, 0, 2, 0, 255, 255, 255, 0] }], [V6_ALL]));
    expect(r.body.ok).toBe(false);
    expect(r.body.outcome).toBe("rejected");
    expect(statuses(r.body)).toEqual([
      "parse=pass", "validity=pass", "trust-store=pass",
      "dns:example.com=fail", "domain:-bad-.example=fail", "dns:example.net=pass", "rdap:192.0.2.0/24=fail"
    ]);
    const [dns, domain, , rdap] = r.body.checks.slice(3);
    expect(dns.message).toBe("No matching TXT record");
    expect(dns.fix).toContain(`at _openauthority.example.com (or at example.com)`);
    expect(dns.fix).toContain(r.body.certificate.fingerprintSha512);
    expect(domain.fix).toMatch(/valid DNS names/);
    expect(rdap.fix).toMatch(/remarks of the RDAP/);
  });

  it("falls back to generic messages when a check gives no error", async () => {
    vi.mocked(verifyDNSTXT).mockResolvedValue({ success: false, resolverResults: [] } as any);
    vi.mocked(verifyWHOIS).mockResolvedValue({ success: false } as any);
    const r = await precheck(await rsaCA([{ dns: "example.com" }, { ip: [192, 0, 2, 0, 255, 255, 255, 0] }], [V6_ALL]));
    expect(r.body.checks.slice(3).map((c: any) => c.message)).toEqual(["DNS verification failed", "RDAP verification failed"]);
    expect(r.body.checks[4].target).toBe("192.0.2.0/24");
  });

  it("reports DNSSEC status, and fails it when the log requires DNSSEC for new CAs", async () => {
    vi.mocked(verifyDNSTXT).mockImplementation(async (d: string) => ({ success: true, resolverResults: [],
      dnssec: d === "example.com" ? { status: "proven" } : { status: "unsigned", detail: "no DS" } }) as any);
    const pem = await rsaCA([{ dns: "example.com" }, { dns: "example.org" }]);
    let r = await precheck(pem);
    expect(statuses(r.body)).toContain("dnssec:example.com=pass");
    expect(statuses(r.body)).toContain("dnssec:example.org=warn");
    expect(r.body.checks.find((c: any) => c.status === "warn").message).toMatch(/unsigned \(no DS\)/);
    expect(r.body.ok).toBe(true);

    env.REQUIRE_DNSSEC_FOR_NEW_CAS = "true";
    vi.mocked(verifyDNSTXT).mockImplementation(async (d: string) => ({ success: true, resolverResults: [],
      ...(d === "example.com" ? { dnssec: { status: "proven" } } : {}) }) as any);
    r = await precheck(pem);
    expect(statuses(r.body)).toContain("dnssec:example.org=fail");
    expect(r.body.checks.find((c: any) => c.status === "fail").message).toMatch(/example.org is not checked/);
    expect(r.body.ok).toBe(false);

    vi.mocked(verifyDNSTXT).mockResolvedValue({ success: true, resolverResults: [], dnssec: { status: "unsupported" } } as any);
    r = await precheck(pem);
    expect(r.body.checks.find((c: any) => c.check === "dnssec").message).toMatch(/is unsupported/);
  });

  it("warns about weak DNSSEC: the domain's own zones (weak, with how to fix it) or the TLD (only a warning)", async () => {
    const tld = { zone: "org", problem: "ECDSA P-256 (alg 13)" };
    vi.mocked(verifyDNSTXT).mockImplementation(async (d: string) => ({ success: true, resolverResults: [],
      dnssec: d === "example.com"
        ? { status: "weak", detail: "x", weak_links: [{ zone: "example.com", problem: "ECDSA P-256 (alg 13)" }] }
        : { status: "proven", weak_links: [tld] } }) as any);
    const r = await precheck(await rsaCA([{ dns: "example.com" }, { dns: "example.org" }]));
    const com = r.body.checks.find((c: any) => c.check === "dnssec" && c.target === "example.com");
    expect(com).toMatchObject({ status: "warn", fix: expect.stringMatching(/ECDSA P-384 \(algorithm 14\)/),
      message: "The TXT answer validates with DNSSEC, but this domain's own zones use weak algorithms: " +
               "example.com: ECDSA P-256 (alg 13). It counts as weak, not proven." });
    const org = r.body.checks.filter((c: any) => c.check === "dnssec" && c.target === "example.org");
    expect(org.map((c: any) => c.status)).toEqual(["warn", "pass"]);
    expect(org[0].message).toBe("DNSSEC above this domain relies on weak algorithms: org: ECDSA P-256 (alg 13). Only the " +
                                "operators of those zones can change that; this domain's status doesn't depend on it.");
    expect(r.body.ok).toBe(true);

    // Without recorded weak links (none to name)
    vi.mocked(verifyDNSTXT).mockResolvedValue({ success: true, resolverResults: [], dnssec: { status: "weak" } } as any);
    const w = await precheck(await rsaCA([{ dns: "example.com" }]));
    expect(w.body.checks.find((c: any) => c.check === "dnssec").message).toMatch(/own zones use weak algorithms: \. It counts/);

    // A log that requires DNSSEC for new CAs refuses a weak domain
    env.REQUIRE_DNSSEC_FOR_NEW_CAS = "true";
    const req = await precheck(await rsaCA([{ dns: "example.com" }]));
    expect(req.body.checks.find((c: any) => c.check === "dnssec").message).toMatch(/example.com is weak/);
    expect(req.body.ok).toBe(false);
  });

  it("explains a certificate it can't read", async () => {
    let r = await precheck(null);
    expect(r.body).toMatchObject({ ok: false, outcome: "rejected", dnsRecords: [] });
    expect(r.body.checks).toEqual([expect.objectContaining({ check: "file", status: "fail", fix: expect.stringMatching(/form field/) })]);

    r = await precheck("-----BEGIN CERTIFICATE-----\ngarbage\n-----END CERTIFICATE-----");
    expect(r.body.checks[0]).toMatchObject({ check: "parse", message: expect.stringMatching(/^Certificate parsing failed/) });

    const pem = await rsaCA([{ dns: "example.com" }]);
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 400 * 86400_000);
    r = await precheck(pem);
    expect(r.body.checks[0]).toMatchObject({ check: "validity", fix: "Upload a certificate that is valid now." });
    expect(verifyDNSTXT).not.toHaveBeenCalled();
  });

  it("rejects a body that isn't a form", async () => {
    const res = await handlePrecheck(new Request("https://x/api/precheck", { method: "POST", body: "{}",
      headers: { "Content-Type": "application/json" } }), env, {});
    expect(res.status).toBe(400);
  });

  it("says when the certificate is already in the trust store", async () => {
    const ca = await insertCA(db);
    const r = await precheck(ca.pem);
    expect(r.body.ok).toBe(false);
    expect(r.body.checks[2]).toMatchObject({ check: "trust-store", status: "fail",
      message: `This certificate is already in the trust store as CA ${ca.id} (active).` });
  });

  it("says when an upload would re-enroll a CA with the same key", async () => {
    const old = await insertCA(db, { dns: "example.com", permitted: [{ dns: "example.org" }] });
    const r = await precheck(await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { serialNumber: "02" }));
    expect(r.body).toMatchObject({ ok: true, outcome: "reenrollment", reenrolls: old.id });
    expect(r.body.checks[2].message).toBe(`This certificate has the key of CA ${old.id}: uploading it re-enrolls that CA, which keeps its standing.`);
  });

  it("says a re-enrollment starts probation over for a CA still on it", async () => {
    const old = await insertCA(db, { dns: "example.com", permitted: [{ dns: "example.org" }], status: "probationary" });
    const r = await precheck(await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { serialNumber: "02" }));
    expect(r.body.checks[2].message).toBe(`This certificate has the key of CA ${old.id}: uploading it re-enrolls that CA. ` +
      "It is still probationary, so its probation starts over.");
  });

  it("checks DNSSEC policy only for new CAs", async () => {
    await insertCA(db, { dns: "example.com" });
    env.REQUIRE_DNSSEC_FOR_NEW_CAS = "true";
    const r = await precheck(await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { serialNumber: "02" }));
    expect(r.body.ok).toBe(true);
  });

  it("refuses a same-key certificate that broadens the constraints", async () => {
    const old = await insertCA(db, { dns: "example.com" });
    const r = await precheck(await makeCA([{ dns: "example.com" }, { dns: "example.net" }], [V4_ALL, V6_ALL], { serialNumber: "02" }));
    expect(r.body.ok).toBe(false);
    expect(r.body.checks[2].message).toMatch(new RegExp(`permits more than CA ${old.id} does: .*example.net`));
  });

  it("refuses a certificate whose key several CAs share", async () => {
    await insertCA(db, { dns: "example.com", serial: "01" });
    await insertCA(db, { dns: "example.com", serial: "02" });
    const r = await precheck(await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { serialNumber: "03" }));
    expect(r.body.checks[2]).toMatchObject({ status: "fail", fix: expect.stringMatching(/reenroll/) });
  });

  it("recognizes a reissue enrolled separately, which an upload would adopt", async () => {
    const old = await insertCA(db, { dns: "example.com", permitted: [{ dns: "example.org" }] });
    const dup = await insertCA(db, { dns: "example.com", serial: "02", status: "probationary" });
    await appendAt(env, { caId: dup.id, checkType: "certificate_added", target: dup.subject, details: "added", checkedAt: new Date() });
    const r = await precheck(dup.pem);
    expect(r.body).toMatchObject({ ok: true, outcome: "reenrollment", reenrolls: old.id });
    expect(r.body.checks[2].message).toMatch(new RegExp(`is CA ${dup.id}, enrolled separately`));
  });

  it("has its own rate limit, separate from uploads", async () => {
    const pem = await rsaCA([{ dns: "example.com" }]);
    for (let i = 0; i < PRECHECK_MAX_REQUESTS; i++) expect((await precheck(pem, "203.0.113.9")).status).toBe(200);
    const r = await precheck(pem, "203.0.113.9");
    expect(r.status).toBe(429);
    expect(r.headers.get("Retry-After")).toBe("3600");
    expect(db.raw.prepare("SELECT key FROM rate_limits").all().every((row: any) => row.key.startsWith("precheck:"))).toBe(true);
    const res = await handlePrecheck(new Request("https://x/api/precheck", { method: "POST", body: new FormData() }), env, {});
    expect(res.status).toBe(200);
  });
});
