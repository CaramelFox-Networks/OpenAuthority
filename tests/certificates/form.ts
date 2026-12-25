import "reflect-metadata";
import { describe, it, expect, afterEach, vi } from "vitest";
import * as x509 from "@peculiar/x509";
import { certificateFormProblem, MAX_NAME_OCTETS, readCertificateForm } from "../../src/certificates/form";
import { commentLine, pemToDer, toPem } from "../../src/certificates/parsing";
import { certificateProfile, parseCertificate } from "../../src/certificate";
import { makeCA, makeCAWithName, V4_ALL, V6_ALL } from "../helpers/certs";

// Certificates that asn1js reads and stricter parsers don't, built by hand.
// conformance/coverage.json holds signed ones, which all three
// implementations are tested against.

type Bytes = number[];
const fromHex = (h: string): Bytes => (h.replace(/ /g, "").match(/../g) ?? []).map(x => parseInt(x, 16));
const text = (s: string): Bytes => Array.from(s, c => c.charCodeAt(0));
function el(tag: number, ...parts: Bytes[]): Bytes {
  const body = parts.flat(), n = body.length;
  return [tag, ...(n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255]), ...body];
}
const seq = (...p: Bytes[]) => el(0x30, ...p);
const oid = (h: string) => el(0x06, fromHex(h));
const CN = oid("550403"), O = oid("55040a");
const name = (...rdns: Bytes[]) => seq(...rdns);
const rdn = (type: Bytes, value: Bytes) => el(0x31, seq(type, value));
const cn = (tag: number, value: Bytes) => name(rdn(CN, el(tag, value)));
const extension = (id: string, value: Bytes, critical?: number) =>
  seq(oid(id), ...(critical === undefined ? [] : [el(0x01, [critical])]), el(0x04, value));
const CONSTRAINTS = seq(oid("551d13"), el(0x01, [0xff]), el(0x04, seq(el(0x01, [0xff]))));
const SAN = (...names: Bytes[]) => extension("551d11", seq(...names));

const P384 = fromHex("301006072a8648ce3d020106052b81040022"), RSA = fromHex("300d06092a864886f70d0101010500");
const SHA384 = fromHex("300a06082a8648ce3d040303");
const SIGNATURE = seq(el(0x02, [1]), el(0x02, [0, 0x80]));
const utc = (s: string) => el(0x17, text(s)), general = (s: string) => el(0x18, text(s));

interface Parts {
  version?: Bytes; serial?: Bytes; issuer?: Bytes; subject?: Bytes; validity?: Bytes; key?: Bytes; keyBits?: Bytes; extra?: Bytes;
  extensions?: Bytes[]; signature?: Bytes; signatureBits?: Bytes; end?: Bytes;
}
const certificate = (p: Parts = {}): Uint8Array => new Uint8Array([...seq(
  seq(
    p.version ?? fromHex("a003020102"), p.serial ?? el(0x02, [1]), SHA384, p.issuer ?? cn(0x0c, text("Test")),
    p.validity ?? seq(utc("260101000000Z"), general("20510101000000Z")), p.subject ?? cn(0x0c, text("Test")),
    seq(p.key ? RSA : P384, p.keyBits ?? el(0x03, [0], p.key ?? [4, ...new Array(96).fill(1)])),
    p.extra ?? [], p.extensions ? el(0xa3, seq(...p.extensions)) : []
  ),
  SHA384, p.signatureBits ?? el(0x03, [0], p.signature ?? SIGNATURE)
), ...(p.end ?? [])]);
const problem = (p: Parts) => certificateFormProblem(certificate(p));
const names = (issuer: Bytes) => problem({ issuer });
const ext = (...extensions: Bytes[]) => problem({ extensions });

afterEach(() => { vi.restoreAllMocks(); });

describe("the form of a certificate", () => {
  it("accepts an ordinary one, with an ECDSA or an RSA key", () => {
    expect(problem({})).toBeNull();
    expect(problem({ extensions: [CONSTRAINTS] })).toBeNull();
    expect(problem({ key: seq(el(0x02, [0, 0x80, 1]), el(0x02, [1, 0, 1])), signature: [1, 2, 3] })).toBeNull();
    expect(certificateFormProblem(certificate().buffer as ArrayBuffer)).toBeNull();
  });

  it("requires DER at every depth", () => {
    const long = certificate();
    expect(problem({ end: [0] })).toMatch(/cut short/);
    expect(problem({ end: [5, 0] })).toBe("the certificate is malformed");
    expect(certificateFormProblem(long.subarray(0, long.length - 1))).toMatch(/longer than what holds it/);
    expect(certificateFormProblem(new Uint8Array())).toBe("the certificate is malformed");
    expect(certificateFormProblem(new Uint8Array([0x30, 0x84, 0, 0, 0, 0]))).toMatch(/cut short/);
    expect(certificateFormProblem(new Uint8Array([0x30, 0x82, 0]))).toMatch(/cut short/);
    expect(problem({ issuer: [0x30, 0x80, 0, 0] })).toMatch(/indefinite/);
    expect(problem({ issuer: [0x30, 0x81, 0] })).toMatch(/shortest form/);
    expect(problem({ issuer: [0x30, 0x82, 0, 0x80, ...new Array(128).fill(5)] })).toMatch(/shortest form/);
    expect(problem({ extra: [0x9f, 0x20, 0] })).toMatch(/more than one byte/);
    let deep: Bytes = [];
    for (let i = 0; i < 40; i++) deep = seq(deep);
    expect(problem({ extra: deep })).toBe("it is nested too deeply");
  });

  it("requires version 3, without unique identifiers", () => {
    for (const version of [[], fromHex("a003020101"), fromHex("a003020103"), fromHex("a0020100")]) {
      expect(problem({ version })).toBe("it is not an X.509 version 3 certificate");
    }
    expect(problem({ extra: [0x81, 1, 0] })).toBe("the certificate is malformed");
    expect(problem({ extensions: [CONSTRAINTS], end: undefined, extra: [0x82, 1, 0] })).toBe("the certificate is malformed");
  });

  it("requires a serial number that isn't negative, padded, empty or over 20 octets", () => {
    expect(problem({ serial: el(0x02, [0]) })).toBeNull();
    expect(problem({ serial: el(0x02, [0x7f, ...new Array(19).fill(0xff)]) })).toBeNull();
    for (const v of [[], [0x80], [0, 1], [1, ...new Array(20).fill(0)]]) {
      expect(problem({ serial: el(0x02, v) }), String(v)).toMatch(/^its serial number is negative/);
    }
  });

  it("requires names of well-formed strings", () => {
    for (const [tag, value] of [[0x0c, text("\xc3\xa9")], [0x12, text("12 3")], [0x13, text("A-Z (0) + 'x'=?")], [0x14, [0xff]],
                                [0x16, text("a@b")], [0x1e, [0, 65, 0x20, 0xac]]] as Array<[number, Bytes]>) {
      expect(names(cn(tag, value)), tag.toString(16)).toBeNull();
    }
    for (const [tag, value] of [[0x0c, [0xff]], [0x12, text("1a")], [0x13, text("a@b")], [0x13, text("a_b")], [0x13, text("a*b")], [0x13, text("a&b")], [0x16, [0x80]], [0x1e, [0]],
                                [0x1e, [0xd8, 0]], [0x1e, [0xdc, 0]], [0x1e, [0xff, 0xfe]], [0x1e, [0xfd, 0xd0]], [0x02, [1]], [0x1c, [0, 0, 0, 65]],
                                [0x30, []]] as Array<[number, Bytes]>) {
      expect(names(cn(tag, value)), tag.toString(16)).toMatch(/isn't a well-formed string/);
    }
    const A = seq(CN, el(0x0c, text("A"))), B = seq(O, el(0x0c, text("B")));
    expect(names(name(el(0x31, A, B)))).toBeNull();
    expect(names(name(el(0x31, B, A)))).toMatch(/not in DER's order/);
    expect(names(name(el(0x31, A, A)))).toMatch(/not in DER's order/);
    expect(names(name(el(0x31)))).toBe("a name is malformed");
    expect(names(name(A))).toBe("a name is malformed");
    expect(names(name(el(0x31, seq(CN, el(0x0c, text("A")), el(0x05)))))).toBe("a name is malformed");
  });

  it("refuses a name with a control character or a line break, in every type of string", () => {
    for (const c of [0x00, 0x09, 0x0a, 0x0d, 0x1f, 0x7f, 0x80, 0x85, 0x9f, 0x2028, 0x2029]) {
      const utf8 = Array.from(new TextEncoder().encode(`a${String.fromCharCode(c)}b`));
      const values: Array<[number, Bytes]> = [[0x0c, utf8], [0x1e, [0, 97, c >> 8, c & 255]]];
      if (c < 0x100) values.push([0x14, [97, c]]);
      if (c < 0x80) values.push([0x16, [97, c]]);
      for (const [tag, value] of values) {
        expect(names(cn(tag, value)), `${tag} ${c}`).toBe("a name has a control character, such as a line break");
        expect(problem({ subject: cn(tag, value) }), `${tag} ${c}`).toBe("a name has a control character, such as a line break");
      }
    }
    for (const c of [" ", "~", "\u00a0", "\u2027", "\u202a"]) {
      expect(names(cn(0x0c, Array.from(new TextEncoder().encode(`a${c}b`)))), c).toBeNull();
    }
  });

  it("limits the length of a name", () => {
    const long = (n: number) => cn(0x0c, new Array(n).fill(97));
    const overhead = 2 + 4 + 4 + 5 + 4 - 4;
    const fits = long(MAX_NAME_OCTETS - overhead - 2);
    expect(fits.length).toBe(MAX_NAME_OCTETS + 4);         // the name's own header is not counted
    expect(names(fits)).toBeNull();
    expect(names(long(MAX_NAME_OCTETS - overhead - 1))).toBe("a name is longer than 1024 octets");
  });

  it("requires well-formed object identifiers", () => {
    for (const bad of ["", "80 01", "55 80 03", "55 84", "55 88 80 80 80 00", "55" + " 01".repeat(63)]) {
      expect(names(name(rdn(oid(bad), el(0x0c, text("A"))))), bad).toBe("an object identifier is malformed");
    }
    expect(names(name(rdn(oid("55 87 ff ff ff 7f"), el(0x0c, text("A")))))).toBeNull();      // 2^31 - 1
  });

  it("requires validity dates in the one form DER has", () => {
    const from = (t: Bytes) => problem({ validity: seq(t, general("20510101000000Z")) });
    for (const good of [utc("240229235959Z"), utc("500101000000Z"), general("20500101000000Z")]) expect(from(good)).toBeNull();
    for (const bad of [utc("2601010000Z"), utc("260101000000+0000"), utc("260101000000"), utc("250229000000Z"), utc("261301000000Z"),
                       utc("260100000000Z"), utc("260101240000Z"), utc("260101006000Z"), utc("260101000060Z"), general("20260101000000.5Z"),
                       general("00010101000000Z"), general("260101000000Z"), utc("20260101000000Z")]) {
      expect(from(bad), text.toString()).toBe("a validity date is malformed");
    }
    expect(from(el(0x0c, text("260101000000Z")))).toBe("its validity is malformed");
    expect(problem({ validity: seq(utc("260101000000Z"), utc("271301000000Z")) })).toBe("a validity date is malformed");
    expect(problem({ validity: seq(utc("260101000000Z"), utc("270101000000Z"), el(0x05)) })).toBe("its validity is malformed");
  });

  it("requires whole-octet BIT STRINGs, and DER in an RSA key or an ECDSA signature", () => {
    expect(problem({ keyBits: el(0x03, [1, 4, 2]) })).toBe("its public key is malformed");
    expect(problem({ keyBits: el(0x03, [0]) })).toBe("its public key is malformed");
    expect(problem({ signatureBits: el(0x03, [4, 0x10]) })).toBe("the certificate is malformed");
    for (const signature of [seq(el(0x02, [1])), seq(el(0x02, [1]), el(0x02, [1]), el(0x02, [1])), seq(el(0x02, [0]), el(0x02, [1])),
                             [...SIGNATURE, 0], [0x30, 0x81, 6, 2, 1, 1, 2, 1, 1], seq(el(0x02, [1]), el(0x02, [0x80])),
                             seq(el(0x02, [0, 1]), el(0x02, [1])), [1, 2, 3]]) {
      expect(problem({ signature }), String(signature)).toMatch(/^its ECDSA signature|^a length/);
    }
    expect(problem({ key: seq(el(0x02, [0x80, 1]), el(0x02, [1, 0, 1])) })).toMatch(/^its RSA public key is negative/);
    expect(problem({ key: seq(el(0x02, [0, 0x80, 1]), el(0x02, [0, 1, 0, 1])) })).toMatch(/^its RSA public key is negative/);
  });

  it("requires each extension once, and critical written as DER does", () => {
    expect(ext(CONSTRAINTS, CONSTRAINTS)).toBe("it has the Basic Constraints extension twice");
    expect(ext(extension("2a03", [1]), extension("2a03", [2]))).toBe("it has an extension twice");
    expect(ext(extension("2a03", [1, 2, 3], 0xff))).toBeNull();        // one that nobody here knows is opaque
    for (const critical of [0, 1]) expect(ext(extension("2a03", [], critical))).toBe("an extension has a BOOLEAN that isn't DER");
    expect(ext(seq(oid("2a03"), el(0x04), el(0x05)))).toBe("an extension is malformed");
    expect(ext(seq(oid("2a03"), el(0x24, el(0x04))))).toBe("an extension is malformed");
    expect(problem({ extra: el(0xa3, seq(CONSTRAINTS), seq()) })).toBe("the certificate is malformed");
    expect(problem({ extra: [...el(0xa3, seq(CONSTRAINTS)), 5, 0] })).toBe("the certificate is malformed");
  });

  const OID = oid("2a03"), INT = el(0x02, [1]), uri = el(0x86, text("http://x.example/a"));
  const known: Array<[string, string, Bytes[], Bytes[]]> = [
    ["Subject Key Identifier", "551d0e", [el(0x04, [1])], [[], el(0x03, [0]), [...el(0x04), 0]]],
    ["Key Usage", "551d0f", [el(0x03, [2, 4]), el(0x03, [7, 6, 0x80])], [el(0x03), el(0x03, [0]), el(0x03, [8, 0]), el(0x03, [3, 4]), el(0x04, [2, 4]),
      // As a double, these bits round to a number with the bit for keyCertSign, which isn't among them
      el(0x03, [7, 0x18, 0, 0, 0, 0, 0, 0, 0x80])]],
    ["Subject Alternative Name", "551d11",
      [seq(), seq(el(0x81, text("a@b")), el(0x82, text("b")), el(0x87, [1, 2, 3, 4]), el(0x87, new Array(16).fill(1)), el(0xa4, seq()), uri),
       ...["urn:uuid:1-2", "ldap://a-b.example/cn=x?y", "file:///a", "http://a", "http://a?b", "http://a.example:80/", "http://a_b.example/%7Ex#y;(z)!*'$", "http://a#b"].map(u => seq(el(0x86, text(u))))],
      [seq(el(0x82, [0x80])), seq(el(0x81, [0x80])), seq(el(0x87, [1])), seq(el(0x87, fromHex("00000000000000000000ffff01020304"))), seq(el(0x0c, [])),
       ...["x", "http://[::1]/", "http://a..b/", "http://a.:80/", "http://a:x/", "http://a:123456/", "http://a/%z", "http://a/%zz", "http://a b", "http://u@h", "1a:b"].map(u => seq(el(0x86, text(u))))]],
    ["Basic Constraints", "551d13", [seq(), seq(el(0x01, [0xff])), seq(el(0x01, [0xff]), INT)],
      [seq(el(0x01, [0])), seq(el(0x01, [1])), seq(el(0x01, [])), seq(el(0x01, [0xff]), el(0x02, [0xff])), seq(el(0x01, [0xff]), el(0x02, [1, 0, 0, 0, 0])), seq(INT, INT)]],
    ["Name Constraints", "551d1e", [seq(), seq(el(0xa0, seq(el(0x82, text("a")))))], [seq([0xa0, 0x80, 0, 0]), el(0x31), [0x30, 0x81, 0]]],
    ["CRL Distribution Points", "551d1f", [seq(), seq(seq()), seq(seq(el(0xa0, el(0xa0, uri))), seq(el(0xa2, uri)))],
      [seq(el(0x31)), seq(seq(el(0xa0))), seq(seq(el(0xa0, el(0xa1)))), seq(seq(el(0xa0, el(0xa0, [0x86, 9]))))]],
    ["Certificate Policies", "551d20", [seq(), seq(seq(OID), seq(oid("2a04"), seq())), seq(seq(oid("55 82 80 80 80 80 00")))], [seq(seq()), seq(OID), seq(seq(OID), seq(OID)), seq(seq(oid("2a80")))]],
    ["Policy Mappings", "551d21", [seq(seq(OID, OID))], [seq(seq(OID)), seq(seq(OID, OID, OID))]],
    ["Authority Key Identifier", "551d23", [seq(), seq(el(0x80, [1]))], [el(0x04, [1]), seq([0x80, 9])]],
    ["Policy Constraints", "551d24", [seq(el(0x80, [0]), el(0x81, [1]))], [seq(el(0x80, [])), seq(el(0x81, [1]), el(0x80, [1])), seq(el(0x80, new Array(9).fill(1)))]],
    ["Extended Key Usage", "551d25", [seq(OID)], [seq(INT), OID]],
    ["Inhibit anyPolicy", "551d36", [INT], [el(0x02, []), el(0x02, [0xff]), seq()]],
    ["Authority Information Access", "2b06010505070101", [seq(), seq(seq(OID, uri))], [seq(seq(OID)), seq(seq(uri, OID)), seq(seq(OID, uri, uri))]]
  ];
  for (const [label, id, good, bad] of known) {
    it(`requires a well-formed ${label} extension`, () => {
      for (const v of good) expect(ext(extension(id, v)), v.toString()).toBeNull();
      for (const v of bad) expect(ext(extension(id, v)), v.toString()).not.toBeNull();
      const critical = ext(extension(id, good[0], 0xff));
      expect(critical).toBe(["551d0e", "551d23", "2b06010505070101"].includes(id) ? `the ${label} extension must not be critical` : null);
    });
  }
  it("reads the alternative names of a real certificate", () => expect(ext(SAN(el(0x82, text("a.example"))))).toBeNull());
});

describe("the text of a name", () => {
  const subject = (n: Bytes) => {
    const r = readCertificateForm(certificate({ subject: n }));
    if ("problem" in r) throw new Error(r.problem);
    return r.subject;
  };
  // What the library writes, which the log's earlier entries hold
  const library = (n: Bytes) => new x509.Name(new Uint8Array(n)).toString();

  it("is what the library writes", () => {
    const strings = ["Example Root CA", 'a,b+c"d\\e<f>g;h', " a", "#a", "a ", "#", "a = b", "É 日本 🔑", "", "  a  ", "a#b c"];
    const types = ["550403", "550407", "550408", "55040a", "55040b", "550406", "550404", "55042a", "55042b", "55040c",
                   "0992268993f22c640119", "2a864886f70d010901", "550405", "2a03", "880388370203"];
    for (const s of strings) {
      for (const t of types) {
        const n = name(rdn(oid(t), el(0x0c, Array.from(new TextEncoder().encode(s)))));
        expect(subject(n), `${t} ${s}`).toBe(library(n));
      }
    }
    const two = name(el(0x31, seq(CN, el(0x0c, text("A"))), seq(O, el(0x0c, text("B")))), rdn(O, el(0x13, text("C, Inc"))));
    expect(subject(two)).toBe("CN=A+O=B, O=C\\, Inc");
    expect(subject(two)).toBe(library(two));
    expect(subject(name())).toBe("");
    for (const [tag, value] of [[0x13, text("P")], [0x16, text("i@j")], [0x1e, [0, 65, 0x20, 0xac]]] as Array<[number, Bytes]>) {
      expect(subject(cn(tag, value))).toBe(library(cn(tag, value)));
    }
  });

  it("escapes a lone space once, and writes a NumericString and the Latin-1 of a T61String as text, which the library doesn't", () => {
    expect(subject(cn(0x0c, text(" ")))).toBe("CN=\\ ");
    expect(subject(cn(0x12, text("12 3")))).toBe("CN=12 3");
    expect(subject(cn(0x14, [0xc9, 0x41]))).toBe("CN=ÉA");
  });
});

describe("a PEM bundle", () => {
  it("can't have a second certificate in a comment line", () => {
    expect(commentLine("CN=a\n-----BEGIN\r\u2028x")).toBe("CN=a -----BEGIN  x");
    expect(commentLine("CN=É, O=日本")).toBe("CN=É, O=日本");
  });

  it("is written in lines of 64 characters", () => {
    for (const n of [0, 1, 47, 48, 49, 96]) {
      const der = new Uint8Array(n).fill(7);
      const pem = toPem("CERTIFICATE", der);
      expect(pem.split("\n").slice(1, -1).every(l => l.length <= 64)).toBe(true);
      expect(pemToDer(pem)).toEqual(der);
    }
  });
});

describe("where the form is required", () => {
  it("refuses an upload whose subject would add another certificate to the PEM exports", async () => {
    const other = await makeCA([{ dns: "victim.example" }], [V4_ALL, V6_ALL], { serialNumber: "66" });
    for (const [separator] of [["\n"], ["\n\n"], ["\r\n"]]) {
      const pem = await makeCAWithName([{ dns: "example.com" }], [V4_ALL, V6_ALL], `Attacker${separator}${other}${separator}`);
      await expect(parseCertificate(pem)).rejects.toThrow(/longer than 1024 octets|control character/);
    }
    await expect(parseCertificate(await makeCAWithName([{ dns: "example.com" }], [V4_ALL, V6_ALL], "a\n-----BEGIN CERTIFICATE-----")))
      .rejects.toThrow("Certificate's encoding is not accepted: a name has a control character, such as a line break.");
  });

  async function malformed(): Promise<string> {
    const der = new Uint8Array(new x509.X509Certificate(await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL])).rawData);
    const at = der.findIndex((_, i) => der[i] === 0x55 && der[i + 1] === 0x1d && der[i + 2] === 0x1e && der[i + 3] === 1);
    der[at + 5] = 1;                                       // critical BOOLEAN: true in BER, not in DER
    return new x509.X509Certificate(der).toString("pem");
  }

  it("on upload, with the reason", async () => {
    await expect(parseCertificate(await malformed())).rejects.toThrow(
      "Certificate's encoding is not accepted: an extension has a BOOLEAN that isn't DER. Some X.509 software would refuse it (docs/CA_POLICY.md).");
  });

  it("of a stored certificate, which is otherwise left out of releases", async () => {
    expect(certificateProfile(await malformed())).toMatchObject({ constraints: null, constraintProblem: expect.stringMatching(/encoding is not accepted/) });
  });

  it("without hiding a fault of its own", () => {
    vi.spyOn(Set.prototype, "add").mockImplementation(() => { throw new TypeError("bug"); });
    expect(() => ext(CONSTRAINTS)).toThrow("bug");
  });
});
