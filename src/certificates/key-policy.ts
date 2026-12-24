/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

// ============================================================
// CA KEY AND SIGNATURE ALGORITHM POLICY
// ============================================================
//
// Which keys and signature algorithms a CA in the trust store may use. This
// meets, and in places exceeds, what browser and OS root programs accept
// today (Mozilla Root Store Policy §5.1, the Chrome Root Program, Apple), so a
// CA in this store works everywhere and uses nothing that is being retired:
//
//   * RSA: at least 3072 bits (root programs: 2048), a multiple of 8, public
//     exponent odd and between 2^16+1 and 2^31-1 (the CA/B Forum's SHOULD
//     goes up to 2^256-1, but Go's crypto/x509, which the client uses, can't
//     read a larger one), encoded as rsaEncryption with NULL parameters.
//     Signs with SHA-256, SHA-384 or SHA-512, as PKCS#1 v1.5 or RSASSA-PSS (MGF1 with
//     the same hash, salt as long as the hash).
//   * ECDSA: P-384 only, signing with ecdsa-with-SHA384, uncompressed point.
//     P-256 is not accepted (docs/CA_POLICY.md); P-521 is accepted by no
//     major root program.
//   * Nothing else: no SHA-1 or MD5, no DSA, and no Ed25519 or Ed448 (which
//     browsers don't accept in certificates).
//
// The algorithm identifiers must be byte-for-byte the encodings listed below
// (as Mozilla's policy does), and the certificate's inner and outer signature
// algorithms must be the same. monitor/oa_rules.py (ca_key_policy_problem)
// implements the same rules, and conformance/certificates.json holds the
// vectors both are tested against.

import * as asn1js from "asn1js";
import { LruCache } from "../utils/lru";

const hex = (b: Uint8Array) => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");

/** SubjectPublicKeyInfo algorithm identifiers, DER hex. */
const SPKI_RSA = "300d06092a864886f70d0101010500";
const SPKI_P384 = "301006072a8648ce3d020106052b81040022";

const PSS = (hashOid: string, salt: string) =>
  "304106092a864886f70d01010a3034a00f300d0609608648016503040" + hashOid + "0500a11c301a06092a864886f70d010108" +
  "300d0609608648016503040" + hashOid + "0500a2030201" + salt;

/** Signature algorithm identifiers each key type may use, DER hex. */
const RSA_SIGNATURES = new Set([
  "300d06092a864886f70d01010b0500",   // sha256WithRSAEncryption
  "300d06092a864886f70d01010c0500",   // sha384WithRSAEncryption
  "300d06092a864886f70d01010d0500",   // sha512WithRSAEncryption
  PSS("201", "20"),                    // RSASSA-PSS, SHA-256, MGF1-SHA-256, salt 32
  PSS("202", "30"),                    // RSASSA-PSS, SHA-384, MGF1-SHA-384, salt 48
  PSS("203", "40")                     // RSASSA-PSS, SHA-512, MGF1-SHA-512, salt 64
]);
const P384_SIGNATURES = new Set(["300a06082a8648ce3d040303"]);   // ecdsa-with-SHA384

const KEY_NAMES: Record<string, string> = {
  "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS", "1.2.840.10045.2.1": "ECDSA",
  "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448", "1.2.840.10040.4.1": "DSA"
};
const CURVE_NAMES: Record<string, string> = {
  "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521"
};
const SIGNATURE_NAMES: Record<string, string> = {
  "1.2.840.113549.1.1.2": "md2WithRSAEncryption", "1.2.840.113549.1.1.4": "md5WithRSAEncryption",
  "1.2.840.113549.1.1.5": "sha1WithRSAEncryption", "1.2.840.113549.1.1.14": "sha224WithRSAEncryption",
  "1.2.840.113549.1.1.11": "sha256WithRSAEncryption", "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
  "1.2.840.113549.1.1.13": "sha512WithRSAEncryption", "1.2.840.113549.1.1.10": "RSASSA-PSS",
  "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.1": "ecdsa-with-SHA224",
  "1.2.840.10045.4.3.2": "ecdsa-with-SHA256", "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
  "1.2.840.10045.4.3.4": "ecdsa-with-SHA512", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
  "1.2.840.10040.4.3": "dsa-with-SHA1", "2.16.840.1.101.3.4.3.2": "dsa-with-SHA256"
};
/** Signature algorithms that are broken or retired outright, whatever the key. */
const BROKEN_SIGNATURES = new Set([
  "1.2.840.113549.1.1.2", "1.2.840.113549.1.1.4", "1.2.840.113549.1.1.5", "1.2.840.10045.4.1", "1.2.840.10040.4.3"
]);

/** The rules in one line, for error messages and the API. */
export const CA_KEY_POLICY =
  "RSA of at least 3072 bits signing with SHA-256, SHA-384 or SHA-512 (PKCS#1 v1.5 or PSS), or ECDSA P-384 " +
  "signing with SHA-384";

const MIN_RSA_BITS = 3072;
const MIN_EXPONENT = 65537n;
const MAX_EXPONENT = (1n << 31n) - 1n;

/** The bytes of a DER element as it was encoded. */
const raw = (b: asn1js.AsnType) => new Uint8Array((b as asn1js.BaseBlock).valueBeforeDecodeView);
const children = (b: asn1js.AsnType) => (b as asn1js.Sequence).valueBlock.value;
const oidOf = (algId: asn1js.AsnType) => (children(algId)[0] as asn1js.ObjectIdentifier).valueBlock.toString();

/** Size in bits of a big-endian unsigned integer (leading zero bytes ignored). */
function bitLength(bytes: Uint8Array): number {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  return bytes[i] === 0 ? 0 : (bytes.length - i - 1) * 8 + (32 - Math.clz32(bytes[i]));
}

const toBigInt = (bytes: Uint8Array) => bytes.length ? BigInt("0x" + hex(bytes)) : 0n;

function rsaKeyProblem(subjectPublicKey: Uint8Array): string | null {
  const parsed = asn1js.fromBER(subjectPublicKey);
  if (parsed.offset === -1 || parsed.offset !== subjectPublicKey.length) return "the RSA public key can't be parsed";
  const [n, e] = children(parsed.result) as asn1js.Integer[];
  if (!(n instanceof asn1js.Integer) || !(e instanceof asn1js.Integer)) return "the RSA public key can't be parsed";
  const bits = bitLength(n.valueBlock.valueHexView);
  if (bits < MIN_RSA_BITS) return `RSA keys must be at least ${MIN_RSA_BITS} bits (this one is ${bits})`;
  if (bits % 8 !== 0) return `RSA key sizes must be a multiple of 8 bits (this one is ${bits})`;
  const exponent = toBigInt(e.valueBlock.valueHexView);
  if (exponent % 2n === 0n || exponent < MIN_EXPONENT || exponent > MAX_EXPONENT) {
    return "the RSA public exponent must be odd and between 2^16+1 and 2^31-1";
  }
  return null;
}

/**
 * Why a CA certificate's key or signature algorithm is not accepted, or null
 * if it is. Takes the certificate's DER.
 */
export function caKeyPolicyProblem(der: ArrayBuffer | Uint8Array): string | null {
  const bytes = der instanceof Uint8Array ? der : new Uint8Array(der);
  // A pure function of the bytes, checked for every stored CA on every release: cached per isolate
  return policyCache.get(latin1(bytes), () => caKeyPolicyProblemUncached(bytes));
}

const policyCache = new LruCache<string | null>(256);

/** The bytes as a string, one character per byte (a cache key). */
function latin1(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return s;
}

function caKeyPolicyProblemUncached(bytes: Uint8Array): string | null {
  let tbsSig: Uint8Array, outerSig: asn1js.AsnType, spkiAlg: asn1js.AsnType, subjectPublicKey: Uint8Array;
  try {
    const cert = asn1js.fromBER(bytes);
    if (cert.offset === -1) throw new Error();
    const [tbs, sigAlg] = children(cert.result);
    const t = children(tbs);
    const i = t[0].idBlock.tagClass === 3 ? 1 : 0;   // [0] version is optional
    tbsSig = raw(t[i + 1]);
    outerSig = sigAlg;
    const spki = children(t[i + 5]);
    spkiAlg = spki[0];
    subjectPublicKey = (spki[1] as asn1js.BitString).valueBlock.valueHexView;
    oidOf(spkiAlg); oidOf(outerSig);
  } catch {
    return "the certificate can't be parsed";
  }

  // The key
  const keyAlg = hex(raw(spkiAlg));
  let allowed: Set<string>;
  if (keyAlg === SPKI_RSA) {
    const problem = rsaKeyProblem(subjectPublicKey);
    if (problem) return problem;
    allowed = RSA_SIGNATURES;
  } else if (keyAlg === SPKI_P384) {
    if (subjectPublicKey.length !== 97 || subjectPublicKey[0] !== 4) return "ECDSA public keys must be uncompressed points";
    allowed = P384_SIGNATURES;
  } else {
    const oid = oidOf(spkiAlg);
    const name = KEY_NAMES[oid] ?? oid;
    if (name === "RSA" || name === "RSA-PSS") return "RSA keys must use the rsaEncryption algorithm identifier with NULL parameters";
    if (name === "ECDSA") {
      const params = children(spkiAlg)[1];
      const curve = params instanceof asn1js.ObjectIdentifier ? params.valueBlock.toString() : "no named curve";
      return `ECDSA ${CURVE_NAMES[curve] ?? curve} keys are not accepted (use P-384)`;
    }
    return `${name} keys are not accepted (use RSA of at least ${MIN_RSA_BITS} bits or ECDSA P-384)`;
  }

  // The signature algorithm
  const sig = hex(raw(outerSig));
  if (allowed.has(sig)) {
    return sig === hex(tbsSig) ? null : "the certificate's inner and outer signature algorithms differ";
  }
  const oid = oidOf(outerSig);
  const name = SIGNATURE_NAMES[oid] ?? oid;
  if (BROKEN_SIGNATURES.has(oid)) return `${name} signatures are not accepted`;
  if (allowed === P384_SIGNATURES) return `ECDSA P-384 keys must sign with ecdsa-with-SHA384 (this certificate uses ${name})`;
  if (oid === "1.2.840.113549.1.1.10") {
    return "RSASSA-PSS must use SHA-256, SHA-384 or SHA-512, MGF1 with the same hash, and a salt as long as the hash";
  }
  if (["1.2.840.113549.1.1.11", "1.2.840.113549.1.1.12", "1.2.840.113549.1.1.13"].includes(oid)) {
    return "RSA PKCS#1 v1.5 signature algorithms must have NULL parameters";
  }
  return `RSA keys must sign with SHA-256, SHA-384 or SHA-512 (this certificate uses ${name})`;
}
