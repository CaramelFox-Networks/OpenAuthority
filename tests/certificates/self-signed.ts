import "reflect-metadata";
import { describe, it, expect } from "vitest";
import * as x509 from "@peculiar/x509";
import { makeCA, makeCertWithForeignSignature, V4_ALL, V6_ALL } from "../helpers/certs";
import { assertSelfSignedRoot, parseCertificate } from "../../src/certificate";

// A CA must be a self-signed root that signed itself: the signature is the
// proof that the submitter holds the private key of the public key it carries.

const NAMES = [{ dns: "example.com" }];
const EXCL = [V4_ALL, V6_ALL];

describe("self-signed root requirement", () => {
  it("accepts a root that signed itself", async () => {
    await expect(parseCertificate(await makeCA(NAMES, EXCL))).resolves.toMatchObject({ isCA: true });
  });

  it("accepts a Key Usage that allows keyCertSign", async () => {
    const victim = await makeCA(NAMES, EXCL);
    const pem = await makeCertWithForeignSignature(victim, NAMES, EXCL,
      { ownKey: true, keyUsage: x509.KeyUsageFlags.keyCertSign | x509.KeyUsageFlags.cRLSign });
    await expect(parseCertificate(pem)).resolves.toMatchObject({ isCA: true });
  });

  it("refuses a certificate with another CA's public key, signed by a different key", async () => {
    const victim = await makeCA(NAMES, EXCL);
    const forged = await makeCertWithForeignSignature(victim, [{ dns: "sub.example.com" }], EXCL);
    await expect(parseCertificate(forged)).rejects.toThrow(/self-signature does not verify/);
  });

  it("refuses a certificate whose issuer is not its subject", async () => {
    const victim = await makeCA(NAMES, EXCL);
    const pem = await makeCertWithForeignSignature(victim, NAMES, EXCL,
      { ownKey: true, issuer: "CN=Some Other Root" });
    await expect(parseCertificate(pem)).rejects.toThrow(/not self-signed: its issuer and subject differ/);
  });

  it("refuses a Key Usage without keyCertSign", async () => {
    const victim = await makeCA(NAMES, EXCL);
    const pem = await makeCertWithForeignSignature(victim, NAMES, EXCL,
      { ownKey: true, keyUsage: x509.KeyUsageFlags.digitalSignature });
    await expect(parseCertificate(pem)).rejects.toThrow(/does not allow keyCertSign/);
  });

  it("refuses a signature algorithm the runtime can't verify", async () => {
    const der = new Uint8Array(new x509.X509Certificate(await makeCA(NAMES, EXCL)).rawData);
    // The outer signatureAlgorithm (the last ecdsa-with-SHA384 OID) becomes an OID no algorithm has
    const oid = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03];
    let at = -1;
    for (let i = 0; i + oid.length <= der.length; i++) if (oid.every((b, j) => der[i + j] === b)) at = i;
    der[at + oid.length - 1] = 0x7f;   // 1.2.840.10045.4.3.127: no such algorithm
    // The key policy refuses it first; the self-signature check would refuse it too
    await expect(parseCertificate(der)).rejects.toThrow(/key or signature algorithm is not accepted: .*1\.2\.840\.10045\.4\.3\.127/);
    await expect(assertSelfSignedRoot(new x509.X509Certificate(der))).rejects.toThrow(/self-signature (could not be verified|does not verify)/);
  });

  it("refuses a corrupted signature", async () => {
    const der = new Uint8Array(new x509.X509Certificate(await makeCA(NAMES, EXCL)).rawData);
    der[der.length - 2] ^= 0xff;   // inside the signature BIT STRING
    await expect(parseCertificate(der)).rejects.toThrow(/self-signature/);
  });
});
