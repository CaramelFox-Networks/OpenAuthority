import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { AsnParser } from "@peculiar/asn1-schema";
import { Certificate } from "@peculiar/asn1-x509";
import * as asn1js from "asn1js";
import { createTestD1 } from "../helpers/d1";
import { insertCA, eligibleHistory, signingKeys, TestCA } from "../helpers/log";
import { V4_ALL } from "../helpers/certs";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { publishLatestRelease, verifyRelease, LEGACY_RELEASE_FORMAT } from "../../src/trust/release";
import { handleExport, handleExportRoutes, parseExportFilter, DEFAULT_EXPORT_FILTER } from "../../src/routes/exports";

// Release format 4 (IP scope, trust purposes), export filters, and the purpose-restricted formats.

let db: ReturnType<typeof createTestD1>;
let env: any;
let excluded: TestCA, open: TestCA, mail: TestCA;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  excluded = await insertCA(db, { dns: "excluded.example", serial: "01" });                       // all IPs excluded
  open = await insertCA(db, { dns: "open.example", serial: "02", excluded: [V4_ALL] });          // IPv6 left open
  mail = await insertCA(db, { dns: "mail.example", serial: "03", permitted: [{ email: "mail.example" }] });
  for (const ca of [excluded, open, mail]) await eligibleHistory(env, ca);
  await createCheckpoint(env);
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const route = (query: string) => handleExportRoutes(new Request(`https://x/api/export?${query}`), env, {}) as Promise<Response>;
const fps = async (res: Response) => ((await res.json()) as any).certificates.map((c: any) => c.fingerprint_sha256).sort();
const fp = (...cas: TestCA[]) => cas.map(c => c.fingerprint_sha256).sort();

describe("release format 4", () => {
  it("records each CA's IP scope and trust purposes, and verifies them offline", async () => {
    const r = (await publishLatestRelease(env))!;
    expect(r.manifest.release_format).toBe(LEGACY_RELEASE_FORMAT);
    const by = Object.fromEntries(r.manifest.certificates.map(c => [c.ca_id, c]));
    expect(by[excluded.id]).toMatchObject({ ip_scope: "excluded", trust_purposes: ["serverAuth", "clientAuth"] });
    expect(by[open.id]).toMatchObject({ ip_scope: "unconstrained", trust_purposes: ["serverAuth", "clientAuth"] });
    expect(by[mail.id]).toMatchObject({ ip_scope: "excluded", trust_purposes: ["serverAuth", "clientAuth", "emailProtection"] });
    expect((await verifyRelease(r, env.SIGNING_PUBLIC_KEY)).valid).toBe(true);

    const lie = JSON.parse(JSON.stringify(r));
    lie.manifest.certificates.find((c: any) => c.ca_id === open.id).ip_scope = "excluded";
    lie.manifest.certificates.find((c: any) => c.ca_id === excluded.id).trust_purposes.push("emailProtection");
    const errors = (await verifyRelease(lie, env.SIGNING_PUBLIC_KEY)).errors.join("\n");
    expect(errors).toContain("ip_scope excluded is not the certificate's (unconstrained)");
    expect(errors).toContain("trust_purposes are not what the certificate's constraints allow");
    // Before format 4 there is nothing to check (only the signature, now broken by the edit)
    lie.manifest.release_format = 3;
    expect((await verifyRelease(lie, env.SIGNING_PUBLIC_KEY)).errors.join("\n")).not.toContain("ip_scope");
  });

  it("puts each CA's purposes in the PEM bundle the contentHash covers", async () => {
    const r = (await publishLatestRelease(env))!;
    const res = await route("format=pem&ip_scope=any");
    const body = await res.text();
    expect(body).toContain("# Trust: serverAuth, clientAuth, emailProtection (never code signing)");
    const hash = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body))).toString("hex");
    expect(hash).toBe(r.manifest.contentHash);
  });
});

describe("export filters", () => {
  it("are strict by default: no CA that can sign for unverified IP addresses", async () => {
    const res = await route("format=json");
    expect(await fps(res)).toEqual(fp(excluded, mail));
    expect(res.headers.get("X-Export-Filter")).toBe("ip_scope=bounded; dnssec=any; purpose=any");
    expect(res.headers.get("X-Export-Certificates")).toBe("2 of 3");
  });

  it("can include every CA, only S/MIME CAs, or only DNSSEC-proven ones", async () => {
    expect(await fps(await route("ip_scope=any"))).toEqual(fp(excluded, open, mail));
    expect(await fps(await route("purpose=email"))).toEqual(fp(mail));
    expect(await fps(await route("dnssec=proven&ip_scope=any"))).toEqual([]);   // no evidence recorded in these tests
    const body = await (await route("ip_scope=any&purpose=email")).json() as any;
    expect(body.selection).toMatchObject({ certificateCount: 1, releaseCertificateCount: 3,
                                           filter: { ip_scope: "any", dnssec: "any", purpose: "email" } });
    expect(body.release.manifest.certificateCount).toBe(3);         // the signed release is whole
  });

  it("reject values they don't know, and differ in ETag", async () => {
    const bad = await route("ip_scope=loose");
    expect(bad.status).toBe(400);
    expect(((await bad.json()) as any).error).toBe("Invalid ip_scope 'loose'. Allowed: bounded, any");
    expect(parseExportFilter(new URLSearchParams(""))).toEqual(DEFAULT_EXPORT_FILTER);
    const a = (await route("format=pem")).headers.get("ETag"), b = (await route("format=pem&ip_scope=any")).headers.get("ETag");
    expect(a).not.toBe(b);
  });

  it("apply to every format", async () => {
    const zip = new TextDecoder("latin1").decode(new Uint8Array(await (await route("format=zip")).arrayBuffer()));
    expect(zip).toContain("openauthority-trusted.pem");
    expect(zip).toContain("openauthority.p11-kit");
    expect(zip).toContain("2 of its 3 CA certificate(s) (ip_scope=bounded; dnssec=any; purpose=any)");
    const profile = await route("format=mobileconfig&purpose=email");
    expect(profile.headers.get("X-Trust-Purposes-Enforced")).toBe("false");
    expect((await profile.text()).match(/com\.apple\.security\.root/g)).toHaveLength(1);
  });

  it("work on releases from before format 4, from the certificates themselves", async () => {
    await publishLatestRelease(env);
    const row = db.raw.prepare("SELECT id, manifest FROM trust_store_releases").get() as any;
    const m = JSON.parse(row.manifest);
    m.release_format = 3;
    for (const c of m.certificates) { delete c.ip_scope; delete c.trust_purposes; }
    db.raw.prepare("UPDATE trust_store_releases SET manifest = ? WHERE id = ?").run(JSON.stringify(m), row.id);
    const body = await (await route("format=json")).json() as any;
    expect(body.release.manifest.release_format).toBe(3);
    expect(body.certificates.map((c: any) => c.fingerprint_sha256).sort()).toEqual(fp(excluded, mail));
    expect(body.certificates.find((c: any) => c.fingerprint_sha256 === mail.fingerprint_sha256).trust_purposes)
      .toEqual(["serverAuth", "clientAuth", "emailProtection"]);
  });
});

describe("purpose-restricted formats", () => {
  function trustedBlocks(text: string) {
    return [...text.matchAll(/-----BEGIN TRUSTED CERTIFICATE-----\n([\s\S]*?)-----END TRUSTED CERTIFICATE-----/g)]
      .map(m => Uint8Array.from(Buffer.from(m[1].replace(/\s/g, ""), "base64")));
  }

  it("openssl: each certificate with its trusted and rejected uses", async () => {
    const res = await route("format=openssl&ip_scope=any");
    expect(res.headers.get("Content-Disposition")).toContain("openauthority-trusted.pem");
    const text = await res.text();
    const blocks = trustedBlocks(text);
    expect(blocks).toHaveLength(3);
    for (const raw of blocks) {
      const certLen = AsnParser.parse(raw, Certificate) && (asn1js.fromBER(raw).offset);
      const aux = asn1js.fromBER(raw.slice(certLen)).result as asn1js.Sequence;
      const [trust, reject, alias] = aux.valueBlock.value as any[];
      const oids = (b: any) => b.valueBlock.value.map((o: any) => o.valueBlock.toString());
      expect(oids(reject)).toContain("1.3.6.1.5.5.7.3.3");                 // never code signing
      const email = oids(trust).includes("1.3.6.1.5.5.7.3.4");
      expect(oids(reject).includes("1.3.6.1.5.5.7.3.4")).toBe(!email);      // S/MIME either trusted or rejected
      expect(alias.valueBlock.value).toBe("Test Constrained CA");
    }
    expect(text.match(/# Trusted for: serverAuth, clientAuth, emailProtection/g)).toHaveLength(1);
  });

  it("p11-kit: each certificate plus an extended key usage stapled to its key", async () => {
    const text = await (await route("format=p11-kit&purpose=email")).text();
    expect(text.match(/class: certificate/g)).toHaveLength(1);
    expect(text).toContain("class: x-certificate-extension\nobject-id: 2.5.29.37\nvalue: \"%30");
    const value = /value: "([^"]+)"/.exec(text)![1];
    const der = Uint8Array.from(value.split("%").slice(1).map(h => parseInt(h, 16)));
    const ext = asn1js.fromBER(der).result as asn1js.Sequence;
    const [id, critical, octets] = ext.valueBlock.value as any[];
    expect([id.valueBlock.toString(), critical.valueBlock.value]).toEqual(["2.5.29.37", true]);
    const ekus = (asn1js.fromBER(octets.valueBlock.valueHexView).result as asn1js.Sequence).valueBlock.value
      .map((o: any) => o.valueBlock.toString());
    expect(ekus).toEqual(["1.3.6.1.5.5.7.3.1", "1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.4"]);
    expect(text).toContain("-----BEGIN PUBLIC KEY-----");
  });

  it("labels are quoted safely", async () => {
    const { buildP11Kit } = await import("../../src/trust/trust-formats");
    const out = buildP11Kit([{ subject: 'CN=Odd "name" 100%\\é', pem: excluded.pem, trust_purposes: ["serverAuth"] }]);
    expect(out).toContain('label: "Odd %22name%22 100%25%5c%c3%a9"');
  });
});

describe("handleExport defaults", () => {
  it("uses the strict filter when called directly", async () => {
    const res = await handleExport(env, "json", {});
    expect(res.headers.get("X-Export-Certificates")).toBe("2 of 3");
  });
});
