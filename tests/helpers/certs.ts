/**
 * Build real self-signed CA certificates with hand-encoded NameConstraints,
 * so tests can exercise edge-case and legacy encodings.
 */
import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import * as asn1js from "asn1js";

export type Name =
  | { dns: string }
  | { ip: number[] }            // raw address+mask bytes
  | { email: string }
  | { uri: string };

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
  if ("uri" in n) {
    return new asn1js.Primitive({
      idBlock: { tagClass: 3, tagNumber: 6 },
      valueHex: new TextEncoder().encode(n.uri)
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

export const V4_ALL = { ip: [0, 0, 0, 0, 0, 0, 0, 0] };
export const V6_ALL = { ip: new Array(32).fill(0) };
export const DNS_ALL = { dns: "" };

const alg = { name: "ECDSA", namedCurve: "P-384", hash: "SHA-384" };
let keysPromise: Promise<CryptoKeyPair> | null = null;

function getKeys(): Promise<CryptoKeyPair> {
  if (!keysPromise) {
    x509.cryptoProvider.set(globalThis.crypto as Crypto);
    keysPromise = crypto.subtle.generateKey(alg, true, ["sign", "verify"]) as Promise<CryptoKeyPair>;
  }
  return keysPromise;
}

/** makeCA, with this text as the subject's common name (a UTF8String, whatever is in it). */
export async function makeCAWithName(permitted: Name[], excluded: Name[], commonName: string): Promise<string> {
  return makeCA(permitted, excluded, { name: [{ CN: [{ utf8String: commonName }] }] });
}

export async function makeCA(
  permitted: Name[],
  excluded: Name[],
  opts: { name?: x509.JsonName; critical?: boolean; serialNumber?: string; rsaBits?: number; p256?: boolean } = {}
): Promise<string> {
  // ECDSA P-384 / SHA-384 by default; with rsaBits, an RSA key signing with SHA-512; with p256, ECDSA
  // P-256 / SHA-256 (which the key policy refuses)
  const rsa = opts.rsaBits
    ? { name: "RSASSA-PKCS1-v1_5", hash: "SHA-512", modulusLength: opts.rsaBits, publicExponent: new Uint8Array([1, 0, 1]) }
    : opts.p256 ? { name: "ECDSA", namedCurve: "P-256", hash: "SHA-256" } : null;
  const keys = rsa ? await crypto.subtle.generateKey(rsa, true, ["sign", "verify"]) as CryptoKeyPair : await getKeys();
  const cert = await x509.X509CertificateGenerator.createSelfSigned({
    serialNumber: opts.serialNumber ?? "01",
    name: opts.name ?? "CN=Test Constrained CA",
    notBefore: new Date(Date.now() - 60_000),
    notAfter: new Date(Date.now() + 365 * 24 * 3600 * 1000),
    signingAlgorithm: rsa ?? alg,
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

/**
 * A CA certificate carrying `victimPem`'s public key but signed by a different
 * key: what someone without the victim's private key could build. With
 * `issuer`, the issuer name differs from the subject; with `keyUsage`, a Key
 * Usage extension with those flags is added.
 */
export async function makeCertWithForeignSignature(
  victimPem: string,
  permitted: Name[],
  excluded: Name[],
  opts: { subject?: string; issuer?: string; ownKey?: boolean; keyUsage?: number } = {}
): Promise<string> {
  x509.cryptoProvider.set(globalThis.crypto as Crypto);
  const own = await getKeys();
  const publicKey = await new x509.X509Certificate(victimPem).publicKey.export(alg, ["verify"]);
  const signer = opts.ownKey ? own : await crypto.subtle.generateKey(alg, true, ["sign", "verify"]) as CryptoKeyPair;
  const subject = opts.subject ?? "CN=Test Constrained CA";
  const extensions: x509.Extension[] = [
    new x509.BasicConstraintsExtension(true, undefined, true),
    new x509.Extension("2.5.29.30", true, nameConstraintsDER(permitted, excluded))
  ];
  if (opts.keyUsage !== undefined) extensions.push(new x509.KeyUsagesExtension(opts.keyUsage, true));
  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: "7f",
    subject,
    issuer: opts.issuer ?? subject,
    notBefore: new Date(Date.now() - 60_000),
    notAfter: new Date(Date.now() + 365 * 24 * 3600 * 1000),
    signingAlgorithm: alg,
    publicKey,
    signingKey: signer.privateKey,
    extensions
  });
  return cert.toString("pem");
}
