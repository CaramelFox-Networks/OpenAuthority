import "reflect-metadata";
import { describe, it, expect } from "vitest";
import * as asn1js from "asn1js";
import { caKeyPolicyProblem, CA_KEY_POLICY } from "../../src/certificates/key-policy";
import { parseCertificate } from "../../src/certificate";
import { makeCA, V4_ALL, V6_ALL } from "../helpers/certs";

// The cases conformance/certificates.json (key_policy) can't produce with a real signing library:
// hand-built certificate structures. Only the fields the policy reads are meaningful.

const fromHex = (h: string) => Uint8Array.from(h.match(/../g)!, b => parseInt(b, 16));
const el = (h: string) => asn1js.fromBER(fromHex(h)).result;

const RSA = "300d06092a864886f70d0101010500";
const P384 = "301006072a8648ce3d020106052b81040022";
const SHA256_RSA = "300d06092a864886f70d01010b0500";
const SHA384_ECDSA = "300a06082a8648ce3d040303";

/** RSAPublicKey DER for a modulus of `bits` bits and exponent `e`. */
function rsaKey(bits: number, e = 65537n): Uint8Array {
  const n = new Uint8Array(bits / 8 + 1);
  n[1] = 0x80; n[n.length - 1] = 1;
  const eh = e.toString(16);
  return new Uint8Array(new asn1js.Sequence({ value: [
    new asn1js.Integer({ valueHex: n }), new asn1js.Integer({ valueHex: fromHex(eh.length % 2 ? "0" + eh : eh) })
  ] }).toBER());
}

function cert(o: { spki?: string; key?: Uint8Array; sig?: string; tbsSig?: string; version?: boolean }): Uint8Array {
  const sig = o.sig ?? SHA256_RSA;
  const tbs = [
    ...(o.version === false ? [] : [new asn1js.Constructed({ idBlock: { tagClass: 3, tagNumber: 0 }, value: [new asn1js.Integer({ value: 2 })] })]),
    new asn1js.Integer({ value: 1 }), el(o.tbsSig ?? sig), new asn1js.Sequence(), new asn1js.Sequence(), new asn1js.Sequence(),
    new asn1js.Sequence({ value: [el(o.spki ?? RSA), new asn1js.BitString({ valueHex: o.key ?? rsaKey(3072) })] })
  ];
  return new Uint8Array(new asn1js.Sequence({ value: [
    new asn1js.Sequence({ value: tbs }), el(sig), new asn1js.BitString({ valueHex: new Uint8Array(8) })
  ] }).toBER());
}

describe("CA key policy", () => {
  it("accepts RSA-3072 and RSA-4096 with exponent 65537, with or without a version field", () => {
    expect(caKeyPolicyProblem(cert({}))).toBeNull();
    expect(caKeyPolicyProblem(cert({ key: rsaKey(4096), version: false }))).toBeNull();
    expect(caKeyPolicyProblem(cert({ key: rsaKey(3072, (1n << 31n) - 1n) }).buffer)).toBeNull();
  });

  it("refuses RSA exponents outside 2^16+1..2^31-1, or even", () => {
    for (const e of [3n, 65535n, 65538n, (1n << 31n) + 1n]) {
      expect(caKeyPolicyProblem(cert({ key: rsaKey(3072, e) })), String(e)).toMatch(/public exponent/);
    }
  });

  it("refuses what it can't parse", () => {
    expect(caKeyPolicyProblem(new Uint8Array([0x30, 0x03, 0x02]))).toBe("the certificate can't be parsed");
    expect(caKeyPolicyProblem(new Uint8Array([0x30, 0x00]))).toBe("the certificate can't be parsed");
    expect(caKeyPolicyProblem(cert({ key: new Uint8Array([0x30, 0x03, 0x02, 0x01]) }))).toBe("the RSA public key can't be parsed");
    expect(caKeyPolicyProblem(cert({ key: new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x01, 0x00]) }))).toBe("the RSA public key can't be parsed");
    expect(caKeyPolicyProblem(cert({ key: new Uint8Array([0x30, 0x02, 0x05, 0x00]) }))).toBe("the RSA public key can't be parsed");
  });

  it("requires rsaEncryption with NULL parameters", () => {
    const want = "RSA keys must use the rsaEncryption algorithm identifier with NULL parameters";
    expect(caKeyPolicyProblem(cert({ spki: "300b06092a864886f70d010101" }))).toBe(want);   // no NULL
    expect(caKeyPolicyProblem(cert({ spki: "300b06092a864886f70d01010a" }))).toBe(want);   // id-RSASSA-PSS
  });

  it("names ECDSA curves, or their absence", () => {
    expect(caKeyPolicyProblem(cert({ spki: "300906072a8648ce3d0201" }))).toBe("ECDSA no named curve keys are not accepted (use P-384)");
    expect(caKeyPolicyProblem(cert({ spki: "301306072a8648ce3d020106082a8648ce3d030107" }))).toBe("ECDSA P-256 keys are not accepted (use P-384)");
  });

  it("requires an uncompressed P-384 point", () => {
    const compressed = new Uint8Array(49); compressed[0] = 2;
    expect(caKeyPolicyProblem(cert({ spki: P384, key: compressed, sig: SHA384_ECDSA }))).toBe("ECDSA public keys must be uncompressed points");
    const uncompressed = new Uint8Array(97); uncompressed[0] = 4;
    expect(caKeyPolicyProblem(cert({ spki: P384, key: uncompressed, sig: SHA384_ECDSA }))).toBeNull();
    expect(caKeyPolicyProblem(cert({ spki: P384, key: uncompressed.subarray(0, 96), sig: SHA384_ECDSA }))).toBe("ECDSA public keys must be uncompressed points");
  });

  it("refuses other key types, by name or OID", () => {
    expect(caKeyPolicyProblem(cert({ spki: "300906072a8648ce380401" }))).toBe("DSA keys are not accepted (use RSA of at least 3072 bits or ECDSA P-384)");
    expect(caKeyPolicyProblem(cert({ spki: "30050603550401" }))).toBe("2.5.4.1 keys are not accepted (use RSA of at least 3072 bits or ECDSA P-384)");
  });

  it("refuses broken, mismatched and badly encoded signature algorithms", () => {
    expect(caKeyPolicyProblem(cert({ sig: "300d06092a864886f70d0101040500" }))).toBe("md5WithRSAEncryption signatures are not accepted");
    expect(caKeyPolicyProblem(cert({ sig: "300b06092a864886f70d01010b" }))).toBe("RSA PKCS#1 v1.5 signature algorithms must have NULL parameters");
    expect(caKeyPolicyProblem(cert({ sig: "300d06092a864886f70d01010a0500" }))).toMatch(/^RSASSA-PSS must use/);
    expect(caKeyPolicyProblem(cert({ sig: SHA384_ECDSA }))).toBe("RSA keys must sign with SHA-256, SHA-384 or SHA-512 (this certificate uses ecdsa-with-SHA384)");
    expect(caKeyPolicyProblem(cert({ sig: "30050603550401" }))).toBe("RSA keys must sign with SHA-256, SHA-384 or SHA-512 (this certificate uses 2.5.4.1)");
    const uncompressed = new Uint8Array(97); uncompressed[0] = 4;
    expect(caKeyPolicyProblem(cert({ spki: P384, key: uncompressed, sig: "300a06082a8648ce3d040304" })))
      .toBe("ECDSA P-384 keys must sign with ecdsa-with-SHA384 (this certificate uses ecdsa-with-SHA512)");
    expect(caKeyPolicyProblem(cert({ sig: SHA256_RSA, tbsSig: "300d06092a864886f70d01010c0500" })))
      .toBe("the certificate's inner and outer signature algorithms differ");
  });

  it("is enforced on upload, with what is accepted", async () => {
    await expect(parseCertificate(await makeCA([{ dns: "a.example" }], [V4_ALL, V6_ALL], { rsaBits: 2048 }))).rejects.toThrow(
      `Certificate's key or signature algorithm is not accepted: RSA keys must be at least 3072 bits (this one is 2048). ` +
      `The trust store accepts ${CA_KEY_POLICY}`);
  });
});
