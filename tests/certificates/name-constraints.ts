import "reflect-metadata";
import { describe, it, expect, beforeAll } from "vitest";
import * as x509 from "@peculiar/x509";
import * as asn1js from "asn1js";
import { parseCertificate } from "../../src/certificate";

// ------------------------------------------------------------------
// Helpers: build real self-signed CA certificates with hand-encoded
// NameConstraints so we can exercise malformed / edge-case encodings.
// ------------------------------------------------------------------

type Name =
  | { dns: string }
  | { ip: number[] }            // raw address+mask bytes
  | { email: string };

function generalName(n: Name): asn1js.BaseBlock {
  if ("dns" in n) {
    return new asn1js.Primitive({
      idBlock: { tagClass: 3, tagNumber: 2 },
      valueHex: new TextEncoder().encode(n.dns)
    });
  }
  if ("ip" in n) {
    return new asn1js.Primitive({
      idBlock: { tagClass: 3, tagNumber: 7 },
      valueHex: new Uint8Array(n.ip)
    });
  }
  return new asn1js.Primitive({
    idBlock: { tagClass: 3, tagNumber: 1 },
    valueHex: new TextEncoder().encode(n.email)
  });
}

function subtrees(tag: 0 | 1, names: Name[]): asn1js.Constructed {
  return new asn1js.Constructed({
    idBlock: { tagClass: 3, tagNumber: tag },
    value: names.map(n => new asn1js.Sequence({ value: [generalName(n)] }))
  });
}

function nameConstraintsDER(permitted: Name[], excluded: Name[]): ArrayBuffer {
  const value: asn1js.BaseBlock[] = [];
  if (permitted.length) value.push(subtrees(0, permitted));
  if (excluded.length) value.push(subtrees(1, excluded));
  return new asn1js.Sequence({ value }).toBER();
}

const V4_ALL = { ip: [0, 0, 0, 0, 0, 0, 0, 0] };
const V6_ALL = { ip: new Array(32).fill(0) };
const DNS_ALL = { dns: "" };

let keys: CryptoKeyPair;
const alg = { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" };

async function makeCA(
  permitted: Name[],
  excluded: Name[],
  opts: { critical?: boolean } = {}
): Promise<string> {
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: "01",
    name: "CN=Test Constrained CA",
    notBefore: new Date(Date.now() - 60_000),
    notAfter: new Date(Date.now() + 365 * 24 * 3600 * 1000),
    signingAlgorithm: alg,
    keys,
    extensions: [
      new x509.BasicConstraintsExtension(true, undefined, true),
      new x509.Extension(
        "2.5.29.30",
        opts.critical ?? true,
        nameConstraintsDER(permitted, excluded)
      )
    ]
  });
  return cert.toString("pem");
}

beforeAll(async () => {
  x509.cryptoProvider.set(globalThis.crypto as Crypto);
  keys = (await crypto.subtle.generateKey(alg, true, ["sign", "verify"])) as CryptoKeyPair;
});

describe("Name Constraints: every name type must be bounded", () => {
  it("rejects a DNS-only CA that does not exclude IP addresses", async () => {
    const pem = await makeCA([{ dns: "example.com" }], []);
    await expect(parseCertificate(pem)).rejects.toThrow(/every IP address/);
  });

  it("rejects a DNS-only CA that excludes only IPv4", async () => {
    const pem = await makeCA([{ dns: "example.com" }], [V4_ALL]);
    await expect(parseCertificate(pem)).rejects.toThrow(/::\/0/);
  });

  it("accepts a DNS-only CA that excludes all IPv4 and IPv6", async () => {
    const pem = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL]);
    const parsed = await parseCertificate(pem);
    expect(parsed.nameConstraints.permittedDNS).toEqual(["example.com"]);
    expect(parsed.nameConstraints.permittedIP).toEqual([]);
    expect(parsed.nameConstraints.excludedIP).toEqual(["0.0.0.0/0", "::/0"]);
  });

  it("rejects an IP-only CA that does not exclude DNS names", async () => {
    const pem = await makeCA([{ ip: [10, 0, 0, 0, 255, 0, 0, 0] }], []);
    await expect(parseCertificate(pem)).rejects.toThrow(/every DNS name/);
  });

  it("accepts an IP-only CA that excludes all DNS names", async () => {
    const pem = await makeCA([{ ip: [10, 0, 0, 0, 255, 0, 0, 0] }], [DNS_ALL]);
    const parsed = await parseCertificate(pem);
    expect(parsed.nameConstraints.permittedIP).toEqual(["10.0.0.0/8"]);
  });

  it("parses IP constraints alongside DNS constraints", async () => {
    // Regression: the asn1-x509 iPAddress converter returns a string, and the
    // old code did `new Uint8Array(string)`, silently dropping every IP constraint.
    const pem = await makeCA(
      [{ dns: "example.com" }, { ip: [192, 0, 2, 0, 255, 255, 255, 0] }],
      []
    );
    const parsed = await parseCertificate(pem);
    expect(parsed.nameConstraints.permittedDNS).toEqual(["example.com"]);
    expect(parsed.nameConstraints.permittedIP).toEqual(["192.0.2.0/24"]);
  });

  it("normalizes host bits in IP constraints", async () => {
    const pem = await makeCA([{ ip: [10, 1, 2, 3, 255, 0, 0, 0] }], [DNS_ALL]);
    const parsed = await parseCertificate(pem);
    expect(parsed.nameConstraints.permittedIP).toEqual(["10.0.0.0/8"]);
  });

  it("rejects non-contiguous IP masks", async () => {
    const pem = await makeCA([{ ip: [10, 0, 1, 0, 255, 0, 255, 0] }], [DNS_ALL]);
    await expect(parseCertificate(pem)).rejects.toThrow(/Non-contiguous/);
  });

  it("rejects malformed iPAddress lengths instead of ignoring them", async () => {
    const pem = await makeCA([{ dns: "example.com" }, { ip: [10, 0, 0, 0] }], [V4_ALL, V6_ALL]);
    await expect(parseCertificate(pem)).rejects.toThrow(/length/);
  });

  it("rejects permitted name types that cannot be verified", async () => {
    const pem = await makeCA(
      [{ dns: "example.com" }, { email: "example.com" }],
      [V4_ALL, V6_ALL]
    );
    await expect(parseCertificate(pem)).rejects.toThrow(/rfc822Name/);
  });

  it("allows excluded name types it does not verify", async () => {
    const pem = await makeCA(
      [{ dns: "example.com" }],
      [V4_ALL, V6_ALL, { email: "" }]
    );
    await expect(parseCertificate(pem)).resolves.toBeDefined();
  });

  it("rejects a non-critical Name Constraints extension", async () => {
    const pem = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { critical: false });
    await expect(parseCertificate(pem)).rejects.toThrow(/critical/);
  });

  it("still rejects CAs with no permitted DNS or IP names", async () => {
    const pem = await makeCA([], [DNS_ALL, V4_ALL, V6_ALL]);
    await expect(parseCertificate(pem)).rejects.toThrow(/Unconstrained root CAs/);
  });
});
