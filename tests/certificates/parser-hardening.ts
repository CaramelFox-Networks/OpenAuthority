import "reflect-metadata";
import { describe, it, expect, afterEach, vi } from "vitest";
import * as x509 from "@peculiar/x509";
import * as asn1js from "asn1js";
import { AsnParser } from "@peculiar/asn1-schema";
import { NameConstraints as Asn1NameConstraints, BasicConstraints as Asn1BasicConstraints } from "@peculiar/asn1-x509";
import { parseCertificate, parseNameConstraints } from "../../src/certificate";

// Name Constraints are validated twice: by the ASN.1 schema library, then by
// a walk over the raw DER that reads the values. The walk must fail closed on
// its own, so these tests also run it on inputs the schema library would
// normally have rejected first.

const alg = { name: "ECDSA", namedCurve: "P-384", hash: "SHA-384" };
let keys: Promise<CryptoKeyPair> | undefined;
async function cert(extensions: x509.Extension[]): Promise<string> {
  x509.cryptoProvider.set(globalThis.crypto as Crypto);
  keys ??= crypto.subtle.generateKey(alg, true, ["sign", "verify"]) as Promise<CryptoKeyPair>;
  return (await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: "01", name: "CN=Hardening", notBefore: new Date(Date.now() - 60_000),
    notAfter: new Date(Date.now() + 86_400_000), signingAlgorithm: alg, keys: await keys, extensions
  })).toString("pem");
}

const bc = (pathLen?: number) => new x509.BasicConstraintsExtension(true, pathLen, true);
const nc = (der: ArrayBuffer) => new x509.Extension("2.5.29.30", true, der);
const prim = (tag: number, bytes: number[] | Uint8Array, tagClass = 3) =>
  new asn1js.Primitive({ idBlock: { tagClass, tagNumber: tag }, valueHex: new Uint8Array(bytes) });
const dns = (s: string) => prim(2, new TextEncoder().encode(s));
const seq = (...value: asn1js.BaseBlock[]) => new asn1js.Sequence({ value });
const ctx = (tag: number, ...value: asn1js.BaseBlock[]) => new asn1js.Constructed({ idBlock: { tagClass: 3, tagNumber: tag }, value });
const constructed = (tag: number) => new asn1js.Constructed({ idBlock: { tagClass: 3, tagNumber: tag },
  value: [new asn1js.OctetString({ valueHex: new Uint8Array(8) })] });

const parse = async (der: ArrayBuffer) => parseCertificate(await cert([bc(), nc(der)]));

afterEach(() => vi.restoreAllMocks());

/** Let the schema library pass the Name Constraints, reporting `count` subtrees. */
function bypassSchema(count: number) {
  const real = AsnParser.parse.bind(AsnParser);
  vi.spyOn(AsnParser, "parse").mockImplementation(((data: any, target: any) =>
    target === Asn1NameConstraints ? { permittedSubtrees: new Array(count) } : real(data, target)) as any);
}

describe("Basic Constraints", () => {
  it("keeps the path length constraint", async () => {
    const p = await parseCertificate(await cert([bc(2), nc(seq(ctx(0, seq(dns("example.com")))).toBER())]));
    expect(p.basicConstraints).toEqual({ isCA: true, pathLenConstraint: 2 });
  });

  it("rejects certificates without Basic Constraints", async () => {
    await expect(parseCertificate(await cert([nc(seq(ctx(0, seq(dns("example.com")))).toBER())])))
      .rejects.toThrow(/not a CA certificate/);
  });

  it("treats Basic Constraints it can't parse as 'not a CA'", async () => {
    // @peculiar/x509 decodes the extension first; fail only our own, later decode.
    const real = AsnParser.parse.bind(AsnParser);
    let decodes = 0;
    vi.spyOn(AsnParser, "parse").mockImplementation(((data: any, target: any) => {
      if (target === Asn1BasicConstraints && ++decodes > 1) throw new Error("bad");
      return real(data, target);
    }) as any);
    vi.spyOn(console, "error").mockImplementation(() => {});
    await expect(parse(seq(ctx(0, seq(dns("example.com")))).toBER())).rejects.toThrow(/not a CA certificate/);
    expect(console.error).toHaveBeenCalled();
  });
});

describe("Name Constraints structure", () => {
  it("is empty when the extension is absent", async () => {
    const c = new x509.X509Certificate(await cert([bc()]));
    expect(parseNameConstraints(c)).toEqual({
      permittedDNS: [], permittedIP: [], excludedDNS: [], excludedIP: [], permittedEmail: [], excludedEmail: []
    });
  });

  it("rejects trailing bytes after the SEQUENCE", async () => {
    const der = new Uint8Array(seq(ctx(0, seq(dns("example.com")))).toBER());
    await expect(parse(new Uint8Array([...der, 0]).buffer)).rejects.toThrow(/encoding is not accepted: the Name Constraints extension is malformed/);
  });

  it("rejects an empty subtree list", async () => {
    await expect(parse(seq(ctx(0)).toBER())).rejects.toThrow(/at least one GeneralSubtree/);
  });

  it("rejects non-printable names", async () => {
    await expect(parse(seq(ctx(0, seq(dns("a\u0001.example")))).toBER())).rejects.toThrow(/printable ASCII/);
  });

  it("accepts an explicit minimum of zero", async () => {
    const p = await parse(seq(ctx(0, seq(dns("example.com"), prim(0, [0])))).toBER());
    expect(p.nameConstraints.permittedDNS).toEqual(["example.com"]);
  });

  it("rejects any other minimum, or a maximum", async () => {
    for (const field of [prim(0, [1]), prim(0, [0, 0]), prim(1, [1])]) {
      await expect(parse(seq(ctx(0, seq(dns("example.com"), field))).toBER())).rejects.toThrow(/minimum\/maximum are not supported/);
    }
  });

  it("ignores excluded subtrees of types it doesn't verify", async () => {
    const p = await parse(seq(ctx(0, seq(dns("example.com"))), ctx(1, seq(prim(6, new TextEncoder().encode("x.example"))))).toBER());
    expect(p.nameConstraints.permittedDNS).toEqual(["example.com"]);
  });
});

describe("the raw walk fails closed even when the schema library accepts", () => {
  const cases: Array<[string, () => ArrayBuffer, number, RegExp]> = [
    ["a root that isn't a SEQUENCE", () => new asn1js.Set({ value: [ctx(0, seq(dns("a.example")))] }).toBER(), 1, /the Name Constraints extension is malformed/],
    ["an element other than [0] or [1]", () => seq(ctx(2, seq(dns("a.example")))).toBER(), 1, /Unexpected element/],
    ["a universal-class element", () => seq(seq(seq(dns("a.example")))).toBER(), 1, /Unexpected element/],
    ["a subtree that isn't a SEQUENCE", () => seq(ctx(0, dns("a.example"))).toBER(), 0, /GeneralSubtree must be a SEQUENCE/],
    ["a subtree with no base", () => seq(ctx(0, seq())).toBER(), 1, /base must be a context-tagged/],
    ["a base that isn't context-tagged", () => seq(ctx(0, seq(new asn1js.Utf8String({ value: "a" })))).toBER(), 1, /base must be a context-tagged/],
    ["a constructed dNSName", () => seq(ctx(0, seq(constructed(2)))).toBER(), 1, /Malformed dNSName/],
    ["a constructed iPAddress", () => seq(ctx(0, seq(constructed(7)))).toBER(), 1, /Malformed iPAddress/],
    ["a permitted name of an unknown type", () => seq(ctx(0, seq(prim(9, [1])))).toBER(), 1, /Permitted GeneralName \[9\] name constraints/],
    ["a subtree count that differs from the schema's", () => seq(ctx(0, seq(dns("a.example")))).toBER(), 2, /parse mismatch/],
  ];
  for (const [name, der, count, error] of cases) {
    it(`rejects ${name}`, async () => {
      const pem = await cert([bc(), nc(der())]);
      bypassSchema(count);
      await expect(parseCertificate(pem)).rejects.toThrow(error);
    });
  }
});
