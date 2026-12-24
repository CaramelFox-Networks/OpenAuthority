import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, eligibleHistory, signingKeys } from "../helpers/log";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { handleExport, handleVerifySnapshot, handleExportRoutes, MAX_VERIFY_BODY_BYTES } from "../../src/routes/exports";
import { generateTrustStoreSnapshot, verifyTrustStoreSnapshot } from "../../src/trust/snapshot";
import { VERIFY_MAX_REQUESTS } from "../../src/config/constants";

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  const good = await insertCA(db, { dns: "good.example" });
  await eligibleHistory(env, good);
  await insertCA(db, { dns: "young.example", serial: "02" });   // active in the DB, not in the log
  await createCheckpoint(env);
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe("export formats", () => {
  it("rejects unknown formats", async () => {
    const res = await handleExport(env, "docx", {});
    expect(res.status).toBe(400);
  });

  it("builds a zip with the manifest, certificates and evidence", async () => {
    const res = await handleExport(env, "zip", {});
    expect(res.headers.get("Content-Type")).toBe("application/zip");
    const bytes = new Uint8Array(await res.arrayBuffer());
    expect([...bytes.slice(0, 4)]).toEqual([0x50, 0x4b, 0x03, 0x04]);
    const text = new TextDecoder("latin1").decode(bytes);
    for (const name of ["README.txt", "manifest.json", "manifest.canonical.json", ".crt", "evidence/"]) expect(text).toContain(name);
  });

  it("builds an Apple configuration profile", async () => {
    const res = await handleExport(env, "mobileconfig", {});
    expect(res.headers.get("Content-Type")).toBe("application/x-apple-aspen-config");
    const body = await res.text();
    expect(body).toContain("<key>PayloadContent</key>");
    for (const line of body.split("\n").filter(l => /^[A-Za-z0-9+/=]+$/.test(l.trim()))) {
      expect(line.trim().length).toBeLessThanOrEqual(52);
    }
  });

  it("signs the profile when a signing key and certificate are set", async () => {
    const x509 = await import("@peculiar/x509");
    x509.cryptoProvider.set(globalThis.crypto as Crypto);
    const alg = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };
    const keys = await crypto.subtle.generateKey(alg, true, ["sign", "verify"]) as CryptoKeyPair;
    const cert = await x509.X509CertificateGenerator.createSelfSigned({ serialNumber: "01", name: "CN=Signer", keys, signingAlgorithm: alg });
    const pkcs8 = Buffer.from(await crypto.subtle.exportKey("pkcs8", keys.privateKey)).toString("base64");
    const res = await handleExport({ ...env, MOBILECONFIG_SIGNING_KEY: pkcs8, MOBILECONFIG_SIGNING_CERT: cert.toString("pem") }, "mobileconfig", {});
    expect(res.headers.get("Content-Type")).toBe("application/x-apple-aspen-config");
    const bytes = new Uint8Array(await res.arrayBuffer());
    expect(bytes[0]).toBe(0x30);                                  // DER, not XML
    expect(new TextDecoder("latin1").decode(bytes)).toContain("<key>PayloadContent</key>");   // the profile, inside
  });

  it("serves the PEM bundle as 'bundle' too", async () => {
    const res = await handleExport(env, "bundle", {});
    expect(res.headers.get("Content-Type")).toBe("application/x-pem-file");
    expect(res.headers.get("X-Manifest-Signature")).not.toBe("unsigned");
  });

  it("lists CAs left out of the release and why", async () => {
    const body = await (await handleExport(env, "json", {})).json() as any;
    expect(body._meta.excluded).toEqual([expect.objectContaining({ reason: expect.any(String) })]);
    expect(body.manifest.signatureAlgorithm).toBe("ECDSA-P256-SHA256");
  });

  it("marks an unsigned release as such", async () => {
    delete env.SIGNING_PRIVATE_KEY;
    const res = await handleExport(env, "json", {});
    expect(res.headers.get("X-Manifest-Signature")).toBe("unsigned");
    const body = await res.json() as any;
    expect(body.manifest.signature).toBeUndefined();
    expect(body.manifest.signatureAlgorithm).toBeUndefined();
  });

  it("omits the exclusions list when nothing was left out", async () => {
    db.raw.exec("UPDATE certificate_authorities SET status = 'revoked' WHERE serial_number = '02'");
    const body = await (await handleExport(env, "json", {})).json() as any;
    expect(body._meta.excluded).toBeUndefined();
  });
});

describe("snapshots", () => {
  it("carries the checkpoint's anchors, tolerating missing or unreadable ones", async () => {
    db.raw.exec(`UPDATE transparency_checkpoints SET external_anchors = '[{"type":"rekor"}]'`);
    expect((await generateTrustStoreSnapshot(env))!.externalAnchors).toEqual([{ type: "rekor" }]);
    db.raw.exec("UPDATE transparency_checkpoints SET external_anchors = NULL");
    expect((await generateTrustStoreSnapshot(env))!.externalAnchors).toEqual([]);
    db.raw.exec("UPDATE transparency_checkpoints SET external_anchors = '{not json'");
    expect((await generateTrustStoreSnapshot(env))!.externalAnchors).toEqual([]);
  });

  it("fails if the release's checkpoint has gone", async () => {
    await generateTrustStoreSnapshot(env);
    db.raw.exec("PRAGMA foreign_keys = OFF; DELETE FROM transparency_checkpoints;");
    await expect(generateTrustStoreSnapshot(env)).rejects.toThrow(/refers to missing checkpoint/);
  });

  it("rejects things that aren't snapshots", async () => {
    expect(await verifyTrustStoreSnapshot(null as any)).toMatchObject({ valid: false, certificateCount: 0 });
    expect((await verifyTrustStoreSnapshot({ manifest: {} } as any)).errors[0]).toMatch(/missing manifest, certificates or evidence/);
  });

  it("rejects a manifest without a certificate list", async () => {
    const snap = (await generateTrustStoreSnapshot(env))!;
    const r = await verifyTrustStoreSnapshot({ ...snap, manifest: { ...snap.manifest, certificates: undefined as any } });
    expect(r).toMatchObject({ valid: false, certificateCount: 0 });
  });
});

describe("POST /api/verify-snapshot", () => {
  const post = (body: BodyInit, headers: Record<string, string> = {}) =>
    handleVerifySnapshot(new Request("https://x/api/verify-snapshot", { method: "POST", body, headers }), env, {});

  it("refuses oversized, non-JSON and empty bodies", async () => {
    expect((await post("{}", { "Content-Length": String(9 * 1024 * 1024) })).status).toBe(413);
    expect((await post("not json")).status).toBe(400);
    expect((await post("{}")).status).toBe(400);
    expect((await post("null")).status).toBe(400);
  });

  it("refuses an object with the same key twice, of which another reader could take the other value", async () => {
    const res = await post('{"snapshot":{"manifest":{"certificates":[],"certificates":[1]},"evidence":[]}}');
    expect(res.status).toBe(400);
    expect(((await res.json()) as any).error).toMatch(/the same key twice/);
  });

  it("stops reading a body over the limit that doesn't declare its length", async () => {
    let sent = 0;
    const chunk = new Uint8Array(1024 * 1024).fill(0x20);
    const body = new ReadableStream({ pull(c) { sent += chunk.length; c.enqueue(chunk); } });   // endless
    const req = new Request("https://x/api/verify-snapshot", { method: "POST", body, duplex: "half" } as any);
    expect((await handleVerifySnapshot(req, env, {})).status).toBe(413);
    expect(sent).toBeLessThanOrEqual(MAX_VERIFY_BODY_BYTES + 3 * chunk.length);
    expect((await handleVerifySnapshot(new Request("https://x/api/verify-snapshot", { method: "POST" }), env, {})).status).toBe(400);
  });

  it("decodes characters split across chunks", async () => {
    const bytes = new TextEncoder().encode(JSON.stringify({ snapshot: { manifest: "é" } }));
    const body = new ReadableStream({ start(c) { for (const b of bytes) c.enqueue(Uint8Array.of(b)); c.close(); } });
    const req = new Request("https://x/api/verify-snapshot", { method: "POST", body, duplex: "half" } as any);
    expect((await handleVerifySnapshot(req, env, {})).status).toBe(200);
  });

  it("limits requests per address, separately from uploads", async () => {
    const from = (ip: string) => post("{}", { "CF-Connecting-IP": ip });
    for (let i = 0; i < VERIFY_MAX_REQUESTS; i++) expect((await from("192.0.2.1")).status).toBe(400);
    const refused = await from("192.0.2.1");
    expect(refused.status).toBe(429);
    expect(refused.headers.get("Retry-After")).toBe("3600");
    expect((await from("192.0.2.2")).status).toBe(400);
  });

  it("verifies against a caller-supplied key", async () => {
    const snapshot = await generateTrustStoreSnapshot(env);
    const other = await signingKeys();
    const mine = await (await post(JSON.stringify({ snapshot }))).json() as any;
    const theirs = await (await post(JSON.stringify({ snapshot, publicKey: other.SIGNING_PUBLIC_KEY }))).json() as any;
    expect(mine.valid).toBe(true);
    expect(theirs.valid).toBe(false);
  });

  it("is routed under both paths", async () => {
    const snapshot = await generateTrustStoreSnapshot(env);
    for (const p of ["/api/verify-snapshot", "/api/transparency/verify-snapshot"]) {
      const res = await handleExportRoutes(new Request(`https://x${p}`, { method: "POST", body: JSON.stringify({ snapshot }) }), env, {});
      expect(res!.status).toBe(200);
    }
    expect(await handleExportRoutes(new Request("https://x/api/other"), env, {})).toBeNull();
  });
});
