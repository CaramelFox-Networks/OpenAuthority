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
  NameConstraints as Asn1NameConstraints
} from "@peculiar/asn1-x509";
import * as asn1js from "asn1js";
import { ParsedCertificate, NameConstraints, BasicConstraints } from "./types";
import { ipRangeFromConstraintBytes } from "./utils/ip";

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
export function parseNameConstraints(cert: x509.X509Certificate): NameConstraints {
  const constraints: NameConstraints = {
    permittedDNS: [],
    permittedIP: [],
    excludedDNS: [],
    excludedIP: []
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

  for (const subtrees of root.valueBlock.value) {
    if (subtrees.idBlock.tagClass !== 3 || subtrees.idBlock.tagNumber > 1) {
      throw new Error("Unexpected element in Name Constraints");
    }

    const isPermitted = subtrees.idBlock.tagNumber === 0;
    const dnsTarget = isPermitted ? constraints.permittedDNS : constraints.excludedDNS;
    const ipTarget = isPermitted ? constraints.permittedIP : constraints.excludedIP;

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
        const bytes: Uint8Array = (base as any).valueBlock?.valueHexView;
        if (!bytes || base.idBlock.isConstructed) {
          throw new Error("Malformed dNSName in Name Constraints");
        }
        for (const b of bytes) {
          if (b < 0x20 || b > 0x7e) {
            throw new Error("dNSName name constraint must be printable ASCII (IA5String)");
          }
        }
        dnsTarget.push(new TextDecoder().decode(bytes));
      } else if (tag === GENERAL_NAME_TAG.iPAddress) {
        const bytes: Uint8Array = (base as any).valueBlock?.valueHexView;
        if (!bytes || base.idBlock.isConstructed) {
          throw new Error("Malformed iPAddress in Name Constraints");
        }
        ipTarget.push(ipRangeFromConstraintBytes(bytes).cidr);
      } else if (isPermitted) {
        // We can only prove control of DNS names (TXT) and IP ranges (RDAP).
        // A permitted subtree of any other type would grant the CA authority
        // over names nobody verified.
        throw new Error(
          `Permitted ${GENERAL_NAME_TAG_NAMES[tag] ?? `GeneralName [${tag}]`} name constraints ` +
          `cannot be verified by OpenAuthority. Only dNSName and iPAddress may be permitted.`
        );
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
 * Enforce that the constraints bound the CA for every name type a TLS
 * relying party will check.
 *
 * RFC 5280 §4.2.1.10 applies constraints per name type: if a certificate
 * has no permitted subtree for a type, names of that type are
 * UNCONSTRAINED. So a CA verified only for "example.com" could otherwise
 * issue for any IP address, and vice versa. Each type must therefore be
 * either permitted (and verified) or excluded entirely — the same rule the
 * CA/Browser Forum Baseline Requirements apply to technically constrained
 * CAs (§7.1.2.10.8).
 *
 *   - no permitted dNSName  -> excluded dNSName "" (zero length = all names)
 *   - no permitted iPAddress -> excluded 0.0.0.0/0 AND ::/0
 */
export function assertConstraintsBoundAllNameTypes(nc: NameConstraints): void {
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

  if (nc.permittedIP.length === 0) {
    const missing = ["0.0.0.0/0", "::/0"].filter(r => !nc.excludedIP.includes(r));
    if (missing.length > 0) {
      throw new Error(
        "Certificate permits no IP addresses but does not exclude them, so it would be " +
        `trusted for every IP address. Add ${missing.join(" and ")} to excludedSubtrees.`
      );
    }
  }
}

/**
 * Parse a PEM or DER encoded certificate
 */
export async function parseCertificate(certData: string | Uint8Array<ArrayBuffer>): Promise<ParsedCertificate> {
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
    subject: cert.subject,
    issuer: cert.issuer,
    serialNumber: cert.serialNumber,
    notBefore: new Date(cert.notBefore),
    notAfter: new Date(cert.notAfter),
    pemData,
    nameConstraints,
    basicConstraints,
    isCA: true
  };
}

/**
 * Convert certificate to PEM format for export
 */
export function toPEM(cert: any): string {
  return cert.pem_data;
}
