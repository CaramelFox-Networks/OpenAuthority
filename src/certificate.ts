/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as
 * published by the Free Software Foundation, either version 3 of the
 * License, or (at your option) any later version.
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import { AsnParser } from "@peculiar/asn1-schema";
import { 
  BasicConstraints as Asn1BasicConstraints,
  NameConstraints as Asn1NameConstraints,
  Certificate as Asn1Certificate
} from "@peculiar/asn1-x509";
import * as asn1js from "asn1js";
import { ParsedCertificate, NameConstraints, BasicConstraints, KeyInfo, IpScope } from "./types";
import { MAX_NAME_CONSTRAINTS } from "./config/constants";
import { ipRangeFromConstraintBytes, parseCIDR, rangeCovers } from "./utils/ip";
import { validateDomainStrict } from "./utils/domain";
import { caKeyPolicyProblem, CA_KEY_POLICY } from "./certificates/key-policy";
import { readCertificateForm } from "./certificates/form";
import { errorMessage } from "./utils/errors";
import { LruCache } from "./utils/lru";

// OID for Name Constraints extension
const NAME_CONSTRAINTS_OID = "2.5.29.30";
// OID for Basic Constraints extension
const BASIC_CONSTRAINTS_OID = "2.5.29.19";

/**
 * Convert ArrayBuffer to hex string
 */
function bufferToHex(buffer: ArrayBuffer): string {
  return Array.from(new Uint8Array(buffer))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

/**
 * Compute SHA-512 hash of certificate DER data
 */
async function computeSHA512(data: ArrayBuffer): Promise<string> {
  const hashBuffer = await crypto.subtle.digest('SHA-512', data);
  return bufferToHex(hashBuffer);
}

/**
 * Compute SHA-256 hash of certificate DER data
 */
async function computeSHA256(data: ArrayBuffer): Promise<string> {
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  return bufferToHex(hashBuffer);
}

/**
 * HIGH PRIORITY #2: Properly parse Basic Constraints using ASN.1 library
 * 
 * BasicConstraints ::= SEQUENCE {
 *   cA                      BOOLEAN DEFAULT FALSE,
 *   pathLenConstraint       INTEGER (0..MAX) OPTIONAL
 * }
 */
function parseBasicConstraints(cert: x509.X509Certificate): BasicConstraints {
  const bcExt = cert.extensions.find(ext => ext.type === BASIC_CONSTRAINTS_OID);

  if (!bcExt) {
    return { isCA: false };
  }

  try {
    const parsed = AsnParser.parse(bcExt.value, Asn1BasicConstraints);

    return {
      isCA: parsed.cA === true,
      pathLenConstraint: parsed.pathLenConstraint !== undefined 
        ? parsed.pathLenConstraint 
        : undefined
    };
  } catch (e: unknown) {
    console.error("Failed to parse Basic Constraints with ASN.1 library:", e);
    // Fallback: return safe default (not a CA)
    return { isCA: false };
  }
}

/** Byte-for-byte equality of two DER encodings. */
function sameBytes(a: ArrayBuffer, b: ArrayBuffer): boolean {
  if (a.byteLength !== b.byteLength) return false;
  const x = new Uint8Array(a), y = new Uint8Array(b);
  for (let i = 0; i < x.length; i++) if (x[i] !== y[i]) return false;
  return true;
}

/**
 * A CA in the trust store must be a self-signed root that signed itself:
 * issuer and subject are the same name, the signature verifies with the
 * certificate's own public key, and, if Key Usage is present, it allows
 * keyCertSign.
 *
 * The signature is the proof that whoever submitted the certificate holds its
 * private key. Without it, anyone could take a CA's public key (it is in every
 * chain the CA serves), wrap it in a certificate of their own, and pass it off
 * as that CA: re-enrollment, which identifies a CA by its key, would then let
 * them replace or pre-empt it.
 *
 * Fails closed: a signature algorithm the runtime can't verify is refused.
 */
export async function assertSelfSignedRoot(cert: x509.X509Certificate): Promise<void> {
  if (!sameBytes(cert.subjectName.toArrayBuffer(), cert.issuerName.toArrayBuffer())) {
    throw new Error(
      "Certificate is not self-signed: its issuer and subject differ. Upload the root certificate itself."
    );
  }

  let valid: boolean;
  try {
    valid = await cert.verify({ publicKey: cert.publicKey, signatureOnly: true });
  } catch (e: unknown) {
    throw new Error(
      `Certificate's self-signature could not be verified (${e instanceof Error ? e.message : String(e)}). ` +
      "Use RSA (PKCS#1 v1.5 or PSS) or ECDSA P-256/P-384 with SHA-256 or stronger.",
      { cause: e }
    );
  }
  if (!valid) {
    throw new Error(
      "Certificate's self-signature does not verify with its own public key, so it was not signed by the " +
      "holder of that key."
    );
  }

  const keyUsage = cert.getExtension(x509.KeyUsagesExtension);
  if (keyUsage && (keyUsage.usages & x509.KeyUsageFlags.keyCertSign) === 0) {
    throw new Error(
      "Certificate's Key Usage extension does not allow keyCertSign, so it cannot sign certificates " +
      "(RFC 5280 Section 4.2.1.3)."
    );
  }
}

/**
 * The CA's key and signature algorithm must be ones the trust store accepts
 * (src/certificates/key-policy.ts, docs/CA_POLICY.md). Stored CAs are held to
 * it too: the constraint re-evaluation job re-parses them every hour.
 */
export function assertKeyPolicy(der: ArrayBuffer): void {
  const problem = caKeyPolicyProblem(der);
  if (problem) {
    throw new Error(
      `Certificate's key or signature algorithm is not accepted: ${problem}. ` +
      `The trust store accepts ${CA_KEY_POLICY} (docs/CA_POLICY.md).`
    );
  }
}

/** The certificate must have a form that every X.509 parser reads alike (src/certificates/form.ts). */
function assertCertificateForm(der: ArrayBuffer): { subject: string; issuer: string } {
  const form = readCertificateForm(der);
  if ("problem" in form) {
    throw new Error(
      `Certificate's encoding is not accepted: ${form.problem}. ` +
      "Some X.509 software would refuse it (docs/CA_POLICY.md)."
    );
  }
  return form;
}

/**
 * GeneralName CHOICE tags (RFC 5280 §4.2.1.6)
 */
const GENERAL_NAME_TAG = {
  otherName: 0,
  rfc822Name: 1,
  dNSName: 2,
  x400Address: 3,
  directoryName: 4,
  ediPartyName: 5,
  uniformResourceIdentifier: 6,
  iPAddress: 7,
  registeredID: 8,
} as const;

const GENERAL_NAME_TAG_NAMES: Record<number, string> = Object.fromEntries(
  Object.entries(GENERAL_NAME_TAG).map(([name, tag]) => [tag, name])
);

/**
 * Parse Name Constraints.
 *
 * NameConstraints ::= SEQUENCE {
 *   permittedSubtrees       [0] GeneralSubtrees OPTIONAL,
 *   excludedSubtrees        [1] GeneralSubtrees OPTIONAL
 * }
 *
 * GeneralSubtree ::= SEQUENCE {
 *   base                    GeneralName,
 *   minimum         [0]     BaseDistance DEFAULT 0,
 *   maximum         [1]     BaseDistance OPTIONAL
 * }
 *
 * This function FAILS CLOSED: any structure it cannot fully interpret
 * throws, rather than returning a partial (and therefore wider) set of
 * constraints.
 *
 * The structure is validated with @peculiar/asn1-x509, but values are
 * read from the raw DER via asn1js because the library's iPAddress
 * converter returns a lossy string (it drops non-contiguous mask
 * information), which is not usable for a trust decision.
 */
/** Read an IA5String-valued GeneralName (dNSName, rfc822Name) as printable ASCII. */
function readIA5(base: asn1js.BaseBlock, kind: string): string {
  const bytes: Uint8Array = (base as any).valueBlock?.valueHexView;
  if (!bytes || base.idBlock.isConstructed) {
    throw new Error(`Malformed ${kind} in Name Constraints`);
  }
  for (const b of bytes) {
    if (b < 0x20 || b > 0x7e) {
      throw new Error(`${kind} name constraint must be printable ASCII (IA5String)`);
    }
  }
  const text = new TextDecoder().decode(bytes);
  const wellFormed = kind === "rfc822Name" && text.includes("@") ? MAILBOX.test(text) : CONSTRAINT_NAME.test(text);
  if (!wellFormed) {
    throw new Error(`${kind} name constraint ${JSON.stringify(text)} is malformed: use "example.com" or ".example.com", without a dot at the end` +
      (kind === "rfc822Name" ? ', or "user@example.com", without quotes' : ""));
  }
  return text;
}

// A name in a constraint: "example.com" or ".example.com", without a dot at the
// end; an email constraint may also be a mailbox, without quotes. Some X.509 parsers refuse the whole certificate for any other form (Go's
// crypto/x509, which our client uses to verify a release).
const LABELS = String.raw`[!-\-/-?A-~]+(?:\.[!-\-/-?A-~]+)*`;
const ATOM = "[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+";
const CONSTRAINT_NAME = new RegExp(String.raw`^(?:\.?${LABELS})?$`);
const MAILBOX = new RegExp(String.raw`^${ATOM}(?:\.${ATOM})*@${LABELS}$`);

/** Whether text could be read as an IP address, which a URI constraint must not be (RFC 5280 §4.2.1.10). */
const isIPAddress = (text: string) => /:|^[0-9.]+$/.test(text);

export function parseNameConstraints(cert: x509.X509Certificate): NameConstraints {
  const constraints: NameConstraints = {
    permittedDNS: [],
    permittedIP: [],
    excludedDNS: [],
    excludedIP: [],
    permittedEmail: [],
    excludedEmail: []
  };

  const ncExt = cert.extensions.find(ext => ext.type === NAME_CONSTRAINTS_OID);

  if (!ncExt) {
    return constraints;
  }

  // RFC 5280 §4.2.1.10: "Conforming CAs MUST mark this extension as critical".
  // A non-critical constraint may be ignored by relying parties that do not
  // implement it, which would leave the CA unconstrained for them.
  if (!ncExt.critical) {
    throw new Error(
      "Name Constraints extension must be marked critical (RFC 5280 Section 4.2.1.10)."
    );
  }

  // Structural validation via the ASN.1 schema library (throws on malformed input)
  const schemaParsed = AsnParser.parse(ncExt.value, Asn1NameConstraints);
  const schemaCount =
    (schemaParsed.permittedSubtrees?.length ?? 0) +
    (schemaParsed.excludedSubtrees?.length ?? 0);

  const der = new Uint8Array(ncExt.value);
  const asn = asn1js.fromBER(der);
  if (asn.offset === -1 || asn.offset !== der.byteLength) {
    throw new Error("Malformed Name Constraints extension");
  }

  const root = asn.result;
  if (!(root instanceof asn1js.Sequence)) {
    throw new Error("Name Constraints must be a SEQUENCE");
  }

  let walkedCount = 0;
  let lastList = -1;

  for (const subtrees of root.valueBlock.value) {
    // permittedSubtrees [0], then excludedSubtrees [1], each at most once
    if (subtrees.idBlock.tagClass !== 3 || subtrees.idBlock.tagNumber > 1 || subtrees.idBlock.tagNumber <= lastList) {
      throw new Error("Unexpected element in Name Constraints");
    }
    lastList = subtrees.idBlock.tagNumber;

    const isPermitted = subtrees.idBlock.tagNumber === 0;
    const dnsTarget = isPermitted ? constraints.permittedDNS : constraints.excludedDNS;
    const ipTarget = isPermitted ? constraints.permittedIP : constraints.excludedIP;
    const emailTarget = isPermitted ? constraints.permittedEmail : constraints.excludedEmail;

    const items = (subtrees as asn1js.Constructed).valueBlock?.value;
    if (!Array.isArray(items) || items.length === 0) {
      throw new Error("GeneralSubtrees must contain at least one GeneralSubtree");
    }

    for (const subtree of items) {
      if (!(subtree instanceof asn1js.Sequence)) {
        throw new Error("GeneralSubtree must be a SEQUENCE");
      }
      walkedCount++;

      const [base, ...rest] = subtree.valueBlock.value;

      // RFC 5280: minimum MUST be zero and maximum MUST be absent
      for (const field of rest) {
        const isMinimumZero =
          field.idBlock.tagClass === 3 &&
          field.idBlock.tagNumber === 0 &&
          (field as any).valueBlock?.valueHexView?.length === 1 &&
          (field as any).valueBlock.valueHexView[0] === 0;
        if (!isMinimumZero) {
          throw new Error("GeneralSubtree minimum/maximum are not supported (RFC 5280 requires minimum=0, no maximum)");
        }
      }

      if (!base || base.idBlock.tagClass !== 3) {
        throw new Error("GeneralSubtree base must be a context-tagged GeneralName");
      }

      const tag = base.idBlock.tagNumber;

      if (tag === GENERAL_NAME_TAG.dNSName) {
        dnsTarget.push(readIA5(base, "dNSName"));
      } else if (tag === GENERAL_NAME_TAG.rfc822Name) {
        emailTarget.push(readIA5(base, "rfc822Name"));
      } else if (tag === GENERAL_NAME_TAG.iPAddress) {
        const bytes: Uint8Array = (base as any).valueBlock?.valueHexView;
        if (!bytes || base.idBlock.isConstructed) {
          throw new Error("Malformed iPAddress in Name Constraints");
        }
        ipTarget.push(ipRangeFromConstraintBytes(bytes).cidr);
      } else if (isPermitted) {
        // We can only prove control of DNS names (TXT), IP ranges (RDAP), and
        // email domains under a verified DNS name. A permitted subtree of any
        // other type would grant the CA authority over names nobody verified.
        throw new Error(
          `Permitted ${GENERAL_NAME_TAG_NAMES[tag] ?? `GeneralName [${tag}]`} name constraints ` +
          `cannot be verified by OpenAuthority. Only dNSName, iPAddress and rfc822Name may be permitted.`
        );
      } else if (tag === GENERAL_NAME_TAG.uniformResourceIdentifier) {
        const host = readIA5(base, "uniformResourceIdentifier");
        if (isIPAddress(host)) throw new Error("A URI name constraint can't be an IP address");
      }
      // Excluded subtrees of other types only narrow the CA; ignore them.
    }
  }

  if (walkedCount !== schemaCount) {
    throw new Error("Name Constraints parse mismatch");
  }

  return constraints;
}

/**
 * The set of DNS names a dNSName or rfc822Name domain constraint covers.
 *
 *   "example.com"  -> example.com and every subdomain   (RFC 5280 dNSName;
 *                     for rfc822Name, mailboxes at example.com only)
 *   ".example.com" -> subdomains of example.com only
 */
interface DomainSet { base: string; includesBase: boolean }

function dnsConstraintSet(constraint: string): DomainSet {
  const lower = constraint.toLowerCase().replace(/\.$/, '');
  return lower.startsWith('.')
    ? { base: lower.slice(1), includesBase: false }
    : { base: lower, includesBase: true };
}

function isSubdomainOrSelf(name: string, base: string): boolean {
  return name === base || name.endsWith(`.${base}`);
}

/**
 * True if every mailbox an rfc822Name constraint permits has a domain inside
 * some permitted dNSName constraint — and therefore inside a domain whose
 * control OpenAuthority verifies via DNS TXT.
 */
export function emailConstraintCoveredByDNS(email: string, permittedDNS: string[]): boolean {
  const lower = email.toLowerCase().replace(/\.$/, '');
  if (lower.length === 0) return false; // "" would permit every mailbox

  // RFC 5280 forms: "user@host" (one mailbox), "host" (all mailboxes at
  // host), ".host" (all mailboxes at any subdomain of host).
  const at = lower.lastIndexOf('@');
  const host = at >= 0 ? lower.slice(at + 1) : lower;
  const subdomainsOnly = at < 0 && host.startsWith('.');
  const domain = subdomainsOnly ? host.slice(1) : host;
  if (!validateDomainStrict(domain).isValid) return false;

  return permittedDNS.some(dns => {
    const set = dnsConstraintSet(dns);
    if (subdomainsOnly) {
      // subdomains(domain) ⊆ set
      return isSubdomainOrSelf(domain, set.base);
    }
    // {domain} ⊆ set
    return set.includesBase
      ? isSubdomainOrSelf(domain, set.base)
      : domain.endsWith(`.${set.base}`);
  });
}

/**
 * Policy check on a CA's name constraints.
 *
 * RFC 5280 §4.2.1.10 applies constraints per name type: a type with no
 * permitted subtree is UNCONSTRAINED. OpenAuthority's policy:
 *
 *   - dNSName: must be permitted (each verified by DNS TXT), or excluded
 *     entirely with a zero-length dNSName. An IP-only CA that left DNS open
 *     would be trusted for every hostname.
 *   - iPAddress: optional. Permitted ranges are verified via RDAP; if none
 *     are listed, IP names are not checked. (Operator decision: IP-address
 *     certificates are rare, so an unconstrained IP namespace is accepted.)
 *   - rfc822Name: permitted entries must fall under a permitted dNSName, so
 *     the DNS verification also proves control of the email domain.
 *
 * At least one dNSName or iPAddress must be permitted.
 */
export function assertConstraintsBoundAllNameTypes(nc: NameConstraints): void {
  const total = nc.permittedDNS.length + nc.permittedIP.length + nc.permittedEmail.length +
    nc.excludedDNS.length + nc.excludedIP.length + nc.excludedEmail.length;
  if (total > MAX_NAME_CONSTRAINTS) {
    throw new Error(`Certificate has ${total} name constraints; at most ${MAX_NAME_CONSTRAINTS} are accepted.`);
  }

  if (nc.permittedDNS.length === 0 && nc.permittedIP.length === 0) {
    throw new Error(
      "Certificate must have Name Constraints extension with permitted DNS names or IP addresses. " +
      "Unconstrained root CAs are not accepted. " +
      "See RFC 5280 Section 4.2.1.10."
    );
  }

  if (nc.permittedDNS.length === 0 && !nc.excludedDNS.includes("")) {
    throw new Error(
      "Certificate permits no DNS names but does not exclude them, so it would be " +
      "trusted for every DNS name. Add a zero-length dNSName to excludedSubtrees."
    );
  }

  const uncovered = nc.permittedEmail.filter(
    email => !emailConstraintCoveredByDNS(email, nc.permittedDNS)
  );
  if (uncovered.length > 0) {
    throw new Error(
      `Permitted rfc822Name constraint(s) ${uncovered.map(e => JSON.stringify(e)).join(", ")} ` +
      "are not within any permitted DNS name, so their domains cannot be verified. " +
      "Each email constraint's domain must fall under a permitted dNSName."
    );
  }
}

// ============================================================
// PER-ISOLATE CACHE OF PARSE RESULTS
// ============================================================
//
// Stored certificates are parsed over and over: the constraint re-evaluation
// re-checks every CA every hour, and releases and the certificate API
// read each CA's profile. Parsing is a pure function of the certificate and
// this code (the self-signature check ignores validity dates), so results,
// failures included, are kept for the life of the isolate, keyed by the PEM
// text. Callers get copies, so changing one can't change the cache.

const CERTIFICATE_CACHE_LIMIT = 256;
const parsedCache = new LruCache<Promise<ParsedCertificate>>(CERTIFICATE_CACHE_LIMIT);
const profileCache = new LruCache<CertificateProfile>(CERTIFICATE_CACHE_LIMIT);

/** Empty the parse caches (tests). */
export function clearCertificateCaches(): void {
  parsedCache.clear();
  profileCache.clear();
}

/**
 * Parse a PEM or DER encoded certificate, and check it against the trust
 * store's policy (CA, key, self-signed root, name constraints). Results for
 * PEM text are cached per isolate.
 */
export function parseCertificate(certData: string | Uint8Array<ArrayBuffer>): Promise<ParsedCertificate> {
  if (typeof certData !== 'string') return parseCertificateUncached(certData);
  return parsedCache.get(certData, () => parseCertificateUncached(certData)).then(p => structuredClone(p));
}

async function parseCertificateUncached(certData: string | Uint8Array<ArrayBuffer>): Promise<ParsedCertificate> {
  // Parse the certificate
  const normalizedCertData =
    typeof certData === 'string'
    ? certData
    : new Uint8Array(certData.buffer.slice(0));

  const cert = new x509.X509Certificate(normalizedCertData);

  // Use properly parsed Basic Constraints
  const basicConstraints = parseBasicConstraints(cert);

  if (!basicConstraints.isCA) {
    throw new Error(
      "Certificate is not a CA certificate. " +
      "Basic Constraints extension must be present with cA=TRUE. " +
      "See RFC 5280 Section 4.2.1.9."
    );
  }

  assertKeyPolicy(cert.rawData);
  const names = assertCertificateForm(cert.rawData);
  await assertSelfSignedRoot(cert);

  // Use properly parsed Name Constraints
  const nameConstraints = parseNameConstraints(cert);

  assertConstraintsBoundAllNameTypes(nameConstraints);

  // Compute fingerprints from the raw DER data
  const fingerprint_sha512 = await computeSHA512(cert.rawData);
  const fingerprint_sha256 = await computeSHA256(cert.rawData);

  // Convert to PEM for storage
  const pemData = cert.toString("pem");

  return {
    fingerprint_sha512,
    fingerprint_sha256,
    subject: names.subject,
    issuer: names.issuer,
    serialNumber: cert.serialNumber,
    notBefore: new Date(cert.notBefore),
    notAfter: new Date(cert.notAfter),
    pemData,
    nameConstraints,
    basicConstraints,
    isCA: true
  };
}

// ============================================================
// CERTIFICATE PROFILE (for the certificate API)
// ============================================================

export interface CertificateProfile {
  emailConstraints: string[];
  ipScope: IpScope;
  key: KeyInfo | null;
  /** The name constraints, or null with the reason if they don't meet the policy (assertConstraintsBoundAllNameTypes) */
  constraints: NameConstraints | null;
  constraintProblem: string | null;
}

const KEY_TYPES: Record<string, string> = {
  "1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS", "1.2.840.10045.2.1": "EC",
  "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448"
};
const CURVES: Record<string, string> = { "1.2.840.10045.3.1.7": "P-256", "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521" };
const SIGNATURE_ALGORITHMS: Record<string, string> = {
  "1.2.840.113549.1.1.4": "md5WithRSAEncryption", "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
  "1.2.840.113549.1.1.11": "sha256WithRSAEncryption", "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
  "1.2.840.113549.1.1.13": "sha512WithRSAEncryption", "1.2.840.113549.1.1.10": "rsassaPss",
  "1.2.840.10045.4.1": "ecdsa-with-SHA1", "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
  "1.2.840.10045.4.3.3": "ecdsa-with-SHA384", "1.2.840.10045.4.3.4": "ecdsa-with-SHA512",
  "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448"
};

/** Size in bits of a big-endian unsigned integer (leading zero bytes ignored). */
function bitLength(bytes: Uint8Array): number {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  return (bytes.length - i - 1) * 8 + (32 - Math.clz32(bytes[i]));
}

export function keyInfo(cert: Asn1Certificate): KeyInfo {
  const spki = cert.tbsCertificate.subjectPublicKeyInfo;
  const oid = spki.algorithm.algorithm;
  const info: KeyInfo = {
    type: KEY_TYPES[oid] ?? oid,
    signature_algorithm: SIGNATURE_ALGORITHMS[cert.signatureAlgorithm.algorithm] ?? cert.signatureAlgorithm.algorithm
  };
  if (info.type === "RSA" || info.type === "RSA-PSS") {
    // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    const seq = asn1js.fromBER(spki.subjectPublicKey).result as asn1js.Sequence;
    info.bits = bitLength((seq.valueBlock.value[0] as asn1js.Integer).valueBlock.valueHexView);
  } else if (info.type === "EC") {
    const curve = asn1js.fromBER(spki.algorithm.parameters!).result as asn1js.ObjectIdentifier;
    const curveOid = curve.valueBlock.toString();
    info.curve = CURVES[curveOid] ?? curveOid;
  }
  return info;
}

function ipScope(nc: NameConstraints): IpScope {
  if (nc.permittedIP.length > 0) return "permitted";
  const all = (prefix: string) => nc.excludedIP.includes(prefix);
  return all("0.0.0.0/0") && all("::/0") ? "excluded" : "unconstrained";
}

/**
 * What the certificate API shows about a stored certificate, from one parse.
 * A certificate that no longer parses gets safe defaults (no email
 * constraints, IP scope "unconstrained", key null); the constraint
 * re-evaluation reports such CAs.
 */
export function certificateProfile(pem: string): CertificateProfile {
  return structuredClone(profileCache.get(pem, () => certificateProfileUncached(pem)));
}

function certificateProfileUncached(pem: string): CertificateProfile {
  try {
    const cert = new x509.X509Certificate(pem);
    assertCertificateForm(cert.rawData);
    const nc = parseNameConstraints(cert);
    let constraintProblem: string | null = null;
    try {
      assertConstraintsBoundAllNameTypes(nc);
    } catch (e) {
      constraintProblem = errorMessage(e);
    }
    return {
      constraints: constraintProblem === null ? nc : null,
      constraintProblem,
      emailConstraints: nc.permittedEmail,
      ipScope: ipScope(nc),
      key: keyInfo(AsnParser.parse(cert.rawData, Asn1Certificate))
    };
  } catch (e) {
    return { emailConstraints: [], ipScope: "unconstrained", key: null, constraints: null, constraintProblem: errorMessage(e) };
  }
}

// ============================================================
// RE-ENROLLMENT: NARROWING ONLY
// ============================================================
//
// A CA may replace its certificate with one that grants it no more than the
// old one (src/routes/reenroll.ts). Per name type (dNSName, iPAddress,
// rfc822Name), RFC 5280 semantics:
//   - permitted: if the old certificate permitted names of the type, the new
//     one must too, and each must fall inside an old one. (Dropping them all
//     would leave the type unconstrained: a broadening.) If the old one
//     permitted none, the type was unconstrained, so anything is narrower.
//   - excluded: every old exclusion must be kept (inside a new exclusion).
// The monitor applies the same rules (monitor/oa_monitor.py).

/** Every name `inner` permits is permitted by `outer` (dNSName constraints). */
export function dnsConstraintCovers(outer: string, inner: string): boolean {
  const o = dnsConstraintSet(outer), i = dnsConstraintSet(inner);
  if (o.base === "") return true;
  if (i.base === "") return false;
  if (i.base === o.base) return o.includesBase || !i.includesBase;
  return i.base.endsWith(`.${o.base}`);
}

/** Every mailbox `inner` permits is permitted by `outer` (rfc822Name constraints). */
export function emailConstraintCovers(outer: string, inner: string): boolean {
  const o = outer.toLowerCase(), i = inner.toLowerCase();
  if (o === i) return true;
  if (o.includes("@")) return false;                       // one mailbox covers only itself
  const iHost = i.includes("@") ? i.slice(i.lastIndexOf("@") + 1) : i;
  if (!o.startsWith(".")) return i.includes("@") && iHost === o;   // all mailboxes at exactly o
  // ".domain": mailboxes at any subdomain of domain
  const domain = o.slice(1);
  const host = iHost.startsWith(".") ? iHost.slice(1) : iHost;
  return iHost.startsWith(".") ? isSubdomainOrSelf(host, domain) : host.endsWith(`.${domain}`);
}

function ipConstraintCovers(outer: string, inner: string): boolean {
  return rangeCovers(parseCIDR(outer), parseCIDR(inner));
}

/** Why `next` grants more than `prev`, or [] if it is the same or narrower. */
export function constraintBroadenings(prev: NameConstraints, next: NameConstraints): string[] {
  const out: string[] = [];
  const kinds: Array<[string, keyof NameConstraints, keyof NameConstraints, (o: string, i: string) => boolean]> = [
    ["DNS name", "permittedDNS", "excludedDNS", dnsConstraintCovers],
    ["IP range", "permittedIP", "excludedIP", ipConstraintCovers],
    ["email", "permittedEmail", "excludedEmail", emailConstraintCovers]
  ];
  for (const [kind, permitted, excluded, covers] of kinds) {
    const prevP = prev[permitted], nextP = next[permitted];
    if (prevP.length > 0) {
      if (nextP.length === 0) out.push(`no ${kind} is permitted any more, which permits every ${kind}`);
      for (const n of nextP) {
        if (!prevP.some(p => covers(p, n))) out.push(`permitted ${kind} ${JSON.stringify(n)} was not permitted before`);
      }
    }
    for (const p of prev[excluded]) {
      if (!next[excluded].some(n => covers(n, p))) out.push(`excluded ${kind} ${JSON.stringify(p)} is no longer excluded`);
    }
  }
  return out;
}

/** The DER of a certificate's SubjectPublicKeyInfo, hex: the key a re-enrollment must keep. */
export function publicKeyHex(pem: string): string {
  return bufferToHex(new x509.X509Certificate(pem).publicKey.rawData);
}
