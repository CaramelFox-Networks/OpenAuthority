import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import * as x509 from "@peculiar/x509";
import { createTestD1 } from "../helpers/d1";
import { makeCA, V4_ALL, V6_ALL } from "../helpers/certs";
import { insertCA } from "../helpers/log";
import { handleUpload } from "../../src/routes/certificates";
import { MAX_CERT_SIZE } from "../../src/config/constants";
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

async function upload(file: Blob | string | null, ip = "192.0.2.1") {
  const form = new FormData();
  if (file !== null) form.append("certificate", file instanceof Blob ? new File([file], "ca") : file);
  const res = await handleUpload(new Request("https://x/api/upload", { method: "POST", body: form,
    headers: { "CF-Connecting-IP": ip } }), env, {});
  return { status: res.status, headers: res.headers, body: await res.json() as any };
}
const blob = (s: string | Uint8Array) => new Blob([s as BlobPart]);
const caCount = () => (db.raw.prepare("SELECT COUNT(*) AS n FROM certificate_authorities").get() as any).n;

describe("upload validation", () => {
  it("requires a certificate file", async () => {
    expect((await upload(null)).status).toBe(400);
    expect((await upload("not a file")).body.error).toMatch(/No certificate file/);
  });

  it("rejects oversized files", async () => {
    const r = await upload(blob("x".repeat(MAX_CERT_SIZE + 1)));
    expect(r.status).toBe(400);
    expect(r.body.error).toMatch(/too large/);
  });

  it("reports parse failures", async () => {
    const r = await upload(blob("-----BEGIN CERTIFICATE-----\ngarbage\n-----END CERTIFICATE-----"));
    expect(r.status).toBe(400);
    expect(r.body.error).toMatch(/^Certificate parsing failed/);
  });

  it("accepts DER as well as PEM", async () => {
    const pem = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL]);
    const der = new Uint8Array(new x509.X509Certificate(pem).rawData);
    const r = await upload(blob(der));
    expect(r.status).toBe(201);
    expect(r.headers.get("X-RateLimit-Remaining")).toBe("4");
  });

  it("rejects certificates outside their validity period", async () => {
    const pem = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL]);
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 400 * 86400_000);
    const r = await upload(blob(pem));
    expect(r.status).toBe(400);
    expect(r.body.error).toMatch(/not currently valid/);
  });

  it("rejects a certificate that is already in the trust store", async () => {
    const ca = await insertCA(db);
    const r = await upload(blob(ca.pem));
    expect(r.status).toBe(409);
    expect(verifyDNSTXT).not.toHaveBeenCalled();
  });

  it("rejects names that aren't valid domains before any lookup", async () => {
    const r = await upload(blob(await makeCA([{ dns: "-bad-.example" }], [V4_ALL, V6_ALL])));
    expect(r.status).toBe(400);
    expect(r.body.error).toMatch(/^Invalid domain in certificate/);
    expect(verifyDNSTXT).not.toHaveBeenCalled();
  });

  it("stops at the first failed DNS check and stores nothing", async () => {
    vi.mocked(verifyDNSTXT).mockResolvedValue({ success: false, error: "TXT record not found", resolverResults: [] } as any);
    const r = await upload(blob(await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL])));
    expect(r.status).toBe(400);
    expect(r.body.error).toBe("DNS verification failed for example.com: TXT record not found");
    expect(r.body.verifications).toEqual([{ domain: "example.com", success: false, error: "TXT record not found" }]);
    expect(caCount()).toBe(0);
  });

  it("can require DNSSEC for new CAs, and reports each domain's DNSSEC status", async () => {
    const ca = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL]);
    env.REQUIRE_DNSSEC_FOR_NEW_CAS = "true";
    vi.mocked(verifyDNSTXT).mockResolvedValue({ success: true, resolverResults: [], dnssec: { status: "unsigned" } } as any);
    let r = await upload(blob(ca));
    expect(r.status).toBe(400);
    expect(r.body.error).toMatch(/^DNSSEC required: example\.com is not DNSSEC-proven \(unsigned\)/);
    expect(r.body.verifications).toEqual([{ domain: "example.com", success: true, dnssec: "unsigned" }]);
    vi.mocked(verifyDNSTXT).mockResolvedValue({ success: true, resolverResults: [] } as any);
    expect((await upload(blob(ca))).body.error).toMatch(/\(not checked\)/);
    expect(caCount()).toBe(0);

    vi.mocked(verifyDNSTXT).mockResolvedValue({ success: true, resolverResults: [], dnssec: { status: "proven" } } as any);
    r = await upload(blob(ca));
    expect(r.status).toBe(201);
    delete env.REQUIRE_DNSSEC_FOR_NEW_CAS;
  });

  it("verifies permitted IP ranges by RDAP and reports a failure", async () => {
    vi.mocked(verifyWHOIS).mockResolvedValue({ success: false, error: "no hash in remarks" } as any);
    const r = await upload(blob(await makeCA([{ dns: "example.com" }, { ip: [192, 0, 2, 0, 255, 255, 255, 0] }], [V6_ALL])));
    expect(r.status).toBe(400);
    expect(r.body.error).toBe("WHOIS verification failed for 192.0.2.0/24: no hash in remarks");
    expect(caCount()).toBe(0);
  });

  it("logs RDAP checks on success", async () => {
    const r = await upload(blob(await makeCA([{ dns: "example.com" }, { ip: [192, 0, 2, 0, 255, 255, 255, 0] }], [V6_ALL])));
    expect(r.status).toBe(201);
    expect(r.body.verifications.ip).toEqual([{ ip: "192.0.2.0/24", success: true }]);
    const types = db.raw.prepare("SELECT check_type FROM verification_log ORDER BY tree_position").all().map((x: any) => x.check_type);
    expect(types).toEqual(["certificate_added", "dns", "whois"]);
  });

  it("limits by client address, treating a missing address as one client", async () => {
    const res = (await handleUpload(new Request("https://x/api/upload", { method: "POST", body: new FormData() }), env, {}));
    expect(res.status).toBe(400);
    expect(db.raw.prepare("SELECT COUNT(*) AS n FROM rate_limits").get()).toEqual({ n: 1 });
  });
});
