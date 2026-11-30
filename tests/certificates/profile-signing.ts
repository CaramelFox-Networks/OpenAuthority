import "reflect-metadata";
import { describe, it, expect, beforeAll } from "vitest";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as x509 from "@peculiar/x509";
import { AsnConvert } from "@peculiar/asn1-schema";
import { ContentInfo, SignedData, id_signedData, id_data } from "@peculiar/asn1-cms";
import { signProfile, profileSigningConfigured } from "../../src/certificates/profile-signing";
import { generateMobileConfig } from "../../src/certificates/mobileconfig";

const PROFILE = new TextEncoder().encode("<plist>hello & goodbye</plist>");

const toPem = (der: ArrayBuffer, label: string) =>
  `-----BEGIN ${label}-----\n${Buffer.from(der).toString("base64").replace(/(.{64})/g, "$1\n")}\n-----END ${label}-----\n`;

async function signer(alg: RsaHashedKeyGenParams | EcKeyGenParams, sign: Algorithm) {
  x509.cryptoProvider.set(globalThis.crypto as Crypto);
  const keys = await crypto.subtle.generateKey(alg, true, ["sign", "verify"]) as CryptoKeyPair;
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: "0badc0de", name: "CN=Profile Signer", keys, signingAlgorithm: { ...alg, ...sign },
    notBefore: new Date(Date.now() - 60_000), notAfter: new Date(Date.now() + 86400_000)
  });
  const pkcs8 = await crypto.subtle.exportKey("pkcs8", keys.privateKey);
  return { keys, cert, pem: cert.toString("pem"), key: toPem(pkcs8, "PRIVATE KEY"), keyBase64: Buffer.from(pkcs8).toString("base64") };
}

const KINDS = {
  "RSA": [{ name: "RSASSA-PKCS1-v1_5", hash: "SHA-256", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, { name: "RSASSA-PKCS1-v1_5" }],
  "ECDSA P-256": [{ name: "ECDSA", namedCurve: "P-256" }, { name: "ECDSA", hash: "SHA-256" }],
  "ECDSA P-384": [{ name: "ECDSA", namedCurve: "P-384" }, { name: "ECDSA", hash: "SHA-384" }]
} as const;

let openssl = false;
beforeAll(() => {
  try { execFileSync("openssl", ["version"]); openssl = true; } catch { /* checked structurally only */ }
});

function opensslVerifies(signed: Uint8Array, certPem: string): string {
  const dir = mkdtempSync(join(tmpdir(), "profile-"));
  try {
    writeFileSync(join(dir, "p.der"), signed);
    writeFileSync(join(dir, "ca.pem"), certPem);
    return execFileSync("openssl", ["cms", "-verify", "-inform", "DER", "-in", join(dir, "p.der"),
      "-CAfile", join(dir, "ca.pem"), "-purpose", "any"], { stdio: ["ignore", "pipe", "pipe"] }).toString();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

describe("signed configuration profiles", () => {
  for (const [kind, [alg, sign]] of Object.entries(KINDS)) {
    it(`signs with ${kind}, and the signature verifies`, async () => {
      const s = await signer(alg as any, sign as any);
      const signed = await signProfile({ MOBILECONFIG_SIGNING_KEY: s.key, MOBILECONFIG_SIGNING_CERT: s.pem } as any, PROFILE);

      const info = AsnConvert.parse(signed, ContentInfo);
      expect(info.contentType).toBe(id_signedData);
      const sd = AsnConvert.parse(info.content, SignedData);
      expect(sd.encapContentInfo.eContentType).toBe(id_data);
      expect(new Uint8Array(sd.encapContentInfo.eContent!.single!.buffer)).toEqual(PROFILE);
      expect(sd.certificates).toHaveLength(1);
      const si = sd.signerInfos[0];
      expect(Buffer.from(si.sid.issuerAndSerialNumber!.serialNumber).toString("hex")).toBe("0badc0de");

      // Verify the signature over the DER SET OF signed attributes ourselves
      const body = Buffer.concat(si.signedAttrs!.map(a => Buffer.from(AsnConvert.serialize(a))));
      expect(body.length).toBeLessThan(128);
      const setOf = Buffer.concat([Buffer.from([0x31, body.length]), body]);   // the attributes as a DER SET OF
      let sig = new Uint8Array(si.signature.buffer);
      if (alg.name === "ECDSA") sig = derToP1363(sig, (alg as EcKeyGenParams).namedCurve === "P-256" ? 32 : 48);
      const verifyAlg = alg.name === "ECDSA" ? { name: "ECDSA", hash: "SHA-256" } : { name: "RSASSA-PKCS1-v1_5" };
      expect(await crypto.subtle.verify(verifyAlg, s.keys.publicKey, sig, setOf)).toBe(true);

      if (openssl) expect(opensslVerifies(signed, s.pem)).toBe("<plist>hello & goodbye</plist>");
    });
  }

  it("reads a final PEM block whose END line is cut short, and parses long junk quickly", async () => {
    const s = await signer(KINDS["ECDSA P-256"][0] as any, KINDS["ECDSA P-256"][1] as any);
    const cut = s.pem.trimEnd().replace(/-----$/, "");
    const signed = await signProfile({ MOBILECONFIG_SIGNING_KEY: s.key, MOBILECONFIG_SIGNING_CERT: cut } as any, PROFILE);
    expect(signed[0]).toBe(0x30);
    const junk = "-----BEGIN ,-----" + "-----BEGIN ,-----a".repeat(50_000);   // CodeQL's slow-regex input
    const start = Date.now();
    await expect(signProfile({ MOBILECONFIG_SIGNING_KEY: s.key, MOBILECONFIG_SIGNING_CERT: junk } as any, PROFILE)).rejects.toThrow();
    expect(Date.now() - start).toBeLessThan(1000);
  });

  it("accepts a base64 key and a chain, and signs a real profile", async () => {
    const s = await signer(KINDS["ECDSA P-256"][0] as any, KINDS["ECDSA P-256"][1] as any);
    const other = await signer(KINDS["ECDSA P-256"][0] as any, KINDS["ECDSA P-256"][1] as any);
    const profile = new TextEncoder().encode(generateMobileConfig([{ pem_data: s.pem, subject: "CN=A <&> B", fingerprint_sha256: "x" }]));
    const signed = await signProfile(
      { MOBILECONFIG_SIGNING_KEY: s.keyBase64, MOBILECONFIG_SIGNING_CERT: s.pem + "\n" + other.pem } as any, profile);
    const sd = AsnConvert.parse(AsnConvert.parse(signed, ContentInfo).content, SignedData);
    expect(sd.certificates).toHaveLength(2);
    expect(new TextDecoder().decode(sd.encapContentInfo.eContent!.single!.buffer)).toContain("A &lt;&amp;&gt; B");
  });

  it("is configured only with both settings, and refuses what it can't sign with", async () => {
    expect(profileSigningConfigured({} as any)).toBe(false);
    expect(profileSigningConfigured({ MOBILECONFIG_SIGNING_KEY: "k" } as any)).toBe(false);
    expect(profileSigningConfigured({ MOBILECONFIG_SIGNING_KEY: "k", MOBILECONFIG_SIGNING_CERT: "c" } as any)).toBe(true);
    for (const cert of ["no pem here", "-----BEGIN CERTIFICATE", "-----BEGIN CERTIFICATE-----AAAA"]) {
      await expect(signProfile({ MOBILECONFIG_SIGNING_KEY: "k", MOBILECONFIG_SIGNING_CERT: cert } as any, PROFILE))
        .rejects.toThrow("holds no PEM certificate");
    }
    const ed = await signer({ name: "ECDSA", namedCurve: "P-521" } as any, { name: "ECDSA", hash: "SHA-512" } as any);
    await expect(signProfile({ MOBILECONFIG_SIGNING_KEY: ed.key, MOBILECONFIG_SIGNING_CERT: ed.pem } as any, PROFILE))
      .rejects.toThrow("must be an RSA or ECDSA P-256/P-384 certificate");
  });
});

function derToP1363(der: Uint8Array, size: number): Uint8Array {
  // SEQUENCE { INTEGER r, INTEGER s }
  let off = 2;
  const read = () => {
    const len = der[off + 1];
    const v = der.slice(off + 2, off + 2 + len);
    off += 2 + len;
    const out = new Uint8Array(size);
    const trimmed = v[0] === 0 ? v.slice(1) : v;
    out.set(trimmed, size - trimmed.length);
    return out;
  };
  const r = read(), s = read();
  return Uint8Array.from([...r, ...s]);
}
