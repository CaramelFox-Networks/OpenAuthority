import "reflect-metadata";
import { describe, it, expect } from "vitest";
import * as x509 from "@peculiar/x509";
import * as asn1js from "asn1js";
import { AsnParser } from "@peculiar/asn1-schema";
import { Certificate } from "@peculiar/asn1-x509";
import { certificateProfile, keyInfo } from "../../src/certificate";
import { makeCA, V4_ALL, V6_ALL } from "../helpers/certs";

async function selfSigned(alg: any, sign: any): Promise<string> {
  x509.cryptoProvider.set(globalThis.crypto as Crypto);
  const keys = await crypto.subtle.generateKey(alg, true, ["sign", "verify"]) as CryptoKeyPair;
  return (await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: "01", name: "CN=K", keys, signingAlgorithm: { ...alg, ...sign }
  })).toString("pem");
}
const asn = (pem: string) => AsnParser.parse(new x509.X509Certificate(pem).rawData, Certificate);

describe("certificate profile: keys", () => {
  it("names Ed25519 and P-384 keys", async () => {
    expect(keyInfo(asn(await selfSigned({ name: "Ed25519" }, {})))).toEqual({ type: "Ed25519", signature_algorithm: "Ed25519" });
    expect(keyInfo(asn(await selfSigned({ name: "ECDSA", namedCurve: "P-384" }, { hash: "SHA-384" }))))
      .toEqual({ type: "EC", curve: "P-384", signature_algorithm: "ecdsa-with-SHA384" });
  });

  it("falls back to OIDs it doesn't know, and sizes RSA-PSS keys", async () => {
    const rsa = asn(await makeCA([{ dns: "a.example" }], [V4_ALL, V6_ALL], { rsaBits: 2048 }));
    rsa.tbsCertificate.subjectPublicKeyInfo.algorithm.algorithm = "1.2.840.113549.1.1.10";
    rsa.signatureAlgorithm.algorithm = "1.2.3.4";
    expect(keyInfo(rsa)).toEqual({ type: "RSA-PSS", bits: 2048, signature_algorithm: "1.2.3.4" });

    const ec = asn(await makeCA([{ dns: "a.example" }], [V4_ALL, V6_ALL]));
    ec.tbsCertificate.subjectPublicKeyInfo.algorithm.parameters =
      new asn1js.ObjectIdentifier({ value: "1.3.36.3.3.2.8.1.1.7" }).toBER();     // brainpoolP256r1
    expect(keyInfo(ec).curve).toBe("1.3.36.3.3.2.8.1.1.7");
    ec.tbsCertificate.subjectPublicKeyInfo.algorithm.algorithm = "1.2.3.5";
    expect(keyInfo(ec)).toEqual({ type: "1.2.3.5", signature_algorithm: "ecdsa-with-SHA256" });
  });
});

describe("certificate profile: name constraints", () => {
  it("reads email constraints and the IP scope from one parse", async () => {
    const p = certificateProfile(await makeCA([{ dns: "m.example" }, { email: "m.example" }], [V4_ALL, V6_ALL]));
    expect(p).toMatchObject({ emailConstraints: ["m.example"], ipScope: "excluded", key: { type: "EC" } });
  });
});
