/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import * as asn1js from "asn1js";
import { AsnConvert, OctetString } from "@peculiar/asn1-schema";
import { AlgorithmIdentifier, Certificate } from "@peculiar/asn1-x509";
import {
  Attribute, CertificateChoices, CertificateSet, ContentInfo, DigestAlgorithmIdentifiers, EncapsulatedContent,
  EncapsulatedContentInfo, IssuerAndSerialNumber, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
  id_contentType, id_data, id_messageDigest, id_signedData, id_signingTime
} from "@peculiar/asn1-cms";
import { Env } from "../types";

// ============================================================
// SIGNED APPLE CONFIGURATION PROFILES
// ============================================================
//
// Apple devices show a profile as "Verified" when it is a CMS SignedData
// (RFC 5652) whose signer chains to a certificate the device trusts.
// With MOBILECONFIG_SIGNING_KEY (PKCS#8, PEM or base64) and
// MOBILECONFIG_SIGNING_CERT (PEM, the signing certificate first, then any
// intermediates) set, the mobileconfig export is signed; otherwise it is
// served unsigned as before.
//
// Supported keys: RSA (PKCS#1 v1.5) and ECDSA P-256 / P-384, all with SHA-256.

const OID = {
  sha256: "2.16.840.1.101.3.4.2.1",
  rsaEncryption: "1.2.840.113549.1.1.1",
  sha256WithRSA: "1.2.840.113549.1.1.11",
  ecPublicKey: "1.2.840.10045.2.1",
  ecdsaWithSHA256: "1.2.840.10045.4.3.2",
  p256: "1.2.840.10045.3.1.7",
  p384: "1.3.132.0.34"
};

/** The DER of each PEM block, in order. Parsed with indexOf, so it is linear in the input. */
function pemBlocks(pem: string): Uint8Array[] {
  const out: Uint8Array[] = [];
  let at = 0;
  for (;;) {
    const begin = pem.indexOf("-----BEGIN ", at);
    if (begin < 0) return out;
    const bodyStart = pem.indexOf("-----", begin + 11);
    const end = bodyStart < 0 ? -1 : pem.indexOf("-----END ", bodyStart + 5);
    if (end < 0) return out;
    out.push(Uint8Array.from(atob(pem.slice(bodyStart + 5, end).replace(/\s+/g, "")), c => c.charCodeAt(0)));
    const close = pem.indexOf("-----", end + 9);
    at = close < 0 ? pem.length : close + 5;
  }
}

function keyBytes(text: string): Uint8Array {
  const blocks = pemBlocks(text);
  return blocks.length ? blocks[0] : Uint8Array.from(atob(text.replace(/\s+/g, "")), c => c.charCodeAt(0));
}

const toBuffer = (u: Uint8Array): ArrayBuffer => u.buffer.slice(u.byteOffset, u.byteOffset + u.byteLength) as ArrayBuffer;

/** Elements in DER SET OF order (X.690 §11.6): by their encodings, byte by byte. */
function sortDer(elements: ArrayBuffer[]): Uint8Array[] {
  return elements.map(e => new Uint8Array(e)).sort((a, b) => {
    for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i] - b[i];
    return a.length - b.length;
  });
}

/** ASN.1 DER of SET OF, elements in DER order. */
function derSetOf(elements: ArrayBuffer[]): ArrayBuffer {
  return new asn1js.Set({ value: sortDer(elements).map(e => asn1js.fromBER(toBuffer(e)).result) }).toBER(false);
}

/** IEEE P1363 (r || s) ECDSA signature to the DER SEQUENCE CMS expects. */
function ecdsaToDer(sig: Uint8Array): ArrayBuffer {
  const half = sig.length / 2;
  const int = (b: Uint8Array) => {
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    const v = b.slice(i);
    return new asn1js.Integer({ valueHex: toBuffer(v[0] & 0x80 ? Uint8Array.of(0, ...v) : v) });
  };
  return new asn1js.Sequence({ value: [int(sig.slice(0, half)), int(sig.slice(half))] }).toBER(false);
}

interface Signer {
  key: CryptoKey;
  sign: (data: ArrayBuffer) => Promise<ArrayBuffer>;
  signatureAlgorithm: string;
}

async function importSigner(cert: Certificate, pkcs8: Uint8Array): Promise<Signer> {
  const spki = cert.tbsCertificate.subjectPublicKeyInfo.algorithm;
  if (spki.algorithm === OID.rsaEncryption) {
    const algo = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
    const key = await crypto.subtle.importKey("pkcs8", pkcs8, algo, false, ["sign"]);
    return { key, signatureAlgorithm: OID.sha256WithRSA, sign: d => crypto.subtle.sign(algo, key, d) };
  }
  if (spki.algorithm === OID.ecPublicKey && spki.parameters) {
    const parsed = asn1js.fromBER(spki.parameters);
    const curveOid = parsed.result instanceof asn1js.ObjectIdentifier ? parsed.result.valueBlock.toString() : "";
    const namedCurve = curveOid === OID.p256 ? "P-256" : curveOid === OID.p384 ? "P-384" : null;
    if (namedCurve) {
      const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "ECDSA", namedCurve }, false, ["sign"]);
      return {
        key, signatureAlgorithm: OID.ecdsaWithSHA256,
        sign: async d => ecdsaToDer(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, d)))
      };
    }
  }
  throw new Error("MOBILECONFIG_SIGNING_CERT must be an RSA or ECDSA P-256/P-384 certificate");
}

/** Whether signing is configured. */
export function profileSigningConfigured(env: Env): boolean {
  return Boolean(env.MOBILECONFIG_SIGNING_KEY && env.MOBILECONFIG_SIGNING_CERT);
}

/**
 * Wrap `content` in a CMS SignedData (attached content, signed attributes:
 * content type, signing time, message digest), DER-encoded.
 */
export async function signProfile(env: Env, content: Uint8Array, now = new Date()): Promise<Uint8Array> {
  const chain = pemBlocks(env.MOBILECONFIG_SIGNING_CERT!).map(der => AsnConvert.parse(der, Certificate));
  if (chain.length === 0) throw new Error("MOBILECONFIG_SIGNING_CERT holds no PEM certificate");
  const leaf = chain[0];
  const signer = await importSigner(leaf, keyBytes(env.MOBILECONFIG_SIGNING_KEY!));

  const digest = await crypto.subtle.digest("SHA-256", content);
  const attribute = (type: string, value: asn1js.BaseBlock) =>
    AsnConvert.serialize(new Attribute({ attrType: type, attrValues: [value.toBER(false)] }));
  const signedAttrs = [
    attribute(id_contentType, new asn1js.ObjectIdentifier({ value: id_data })),
    attribute(id_signingTime, new asn1js.UTCTime({ valueDate: now })),
    attribute(id_messageDigest, new asn1js.OctetString({ valueHex: digest }))
  ];
  // The signature covers the attributes as a DER SET OF, so they are embedded in that (sorted) order.
  const signedAttrsDer = derSetOf(signedAttrs);
  const ordered = sortDer(signedAttrs).map(der => AsnConvert.parse(der, Attribute));
  const signature = await signer.sign(signedAttrsDer);

  const sha256 = new AlgorithmIdentifier({ algorithm: OID.sha256 });
  const signerInfo = new SignerInfo({
    version: 1,
    sid: new SignerIdentifier({
      issuerAndSerialNumber: new IssuerAndSerialNumber({
        issuer: leaf.tbsCertificate.issuer,
        serialNumber: leaf.tbsCertificate.serialNumber
      })
    }),
    digestAlgorithm: sha256,
    signedAttrs: ordered,
    signatureAlgorithm: new AlgorithmIdentifier({ algorithm: signer.signatureAlgorithm }),
    signature: new OctetString(signature)
  });
  const signedData = new SignedData({
    version: 1,
    digestAlgorithms: new DigestAlgorithmIdentifiers([sha256]),
    encapContentInfo: new EncapsulatedContentInfo({
      eContentType: id_data,
      eContent: new EncapsulatedContent({ single: new OctetString(toBuffer(content)) })
    }),
    certificates: new CertificateSet(chain.map(certificate => new CertificateChoices({ certificate }))),
    signerInfos: new SignerInfos([signerInfo])
  });
  return new Uint8Array(AsnConvert.serialize(new ContentInfo({
    contentType: id_signedData,
    content: AsnConvert.serialize(signedData)
  })));
}
