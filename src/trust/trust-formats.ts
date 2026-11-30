/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import "reflect-metadata";
import * as asn1js from "asn1js";
import * as x509 from "@peculiar/x509";
import { extractCN, pemToDer } from "../certificates/parsing";
import { TrustPurpose } from "./release";

// ============================================================
// PURPOSE-RESTRICTED TRUST STORE FORMATS
// ============================================================
//
// A plain PEM bundle trusts every CA for everything. These formats carry each
// CA's allowed purposes so the trust store enforces them: TLS server and
// client authentication, S/MIME only where the release allows it, and never
// code signing.
//
//   openssl   OpenSSL "TRUSTED CERTIFICATE"s: each certificate followed by
//             trust settings (trusted and rejected extended key usages), as
//             `openssl x509 -addtrust ... -addreject ...` writes them.
//   p11-kit   p11-kit trust objects (Fedora/RHEL /etc/pki/ca-trust/source/,
//             Arch, etc.): each certificate, plus an extended key usage
//             extension "stapled" to its key, which limits it to those uses.

export interface PurposeCert { subject: string; pem: string; trust_purposes: TrustPurpose[] }

const EKU_OID: Record<TrustPurpose | "codeSigning", string> = {
  serverAuth: "1.3.6.1.5.5.7.3.1",
  clientAuth: "1.3.6.1.5.5.7.3.2",
  codeSigning: "1.3.6.1.5.5.7.3.3",
  emailProtection: "1.3.6.1.5.5.7.3.4"
};

/** Purposes a release CA is explicitly refused for. */
function rejected(purposes: TrustPurpose[]): string[] {
  return [EKU_OID.codeSigning, ...(purposes.includes("emailProtection") ? [] : [EKU_OID.emailProtection])];
}

const oid = (value: string) => new asn1js.ObjectIdentifier({ value });

function pemBlock(label: string, der: Uint8Array | ArrayBuffer): string {
  const b64 = btoa(String.fromCharCode(...new Uint8Array(der)));
  return `-----BEGIN ${label}-----\n${b64.replace(/(.{64})(?=.)/g, "$1\n")}\n-----END ${label}-----\n`;
}

/**
 * OpenSSL X509_CERT_AUX (crypto/x509/x_x509a.c):
 *   SEQUENCE { trust SEQUENCE OF OID, reject [0] IMPLICIT SEQUENCE OF OID, alias UTF8String }
 */
function certAux(c: PurposeCert): ArrayBuffer {
  return new asn1js.Sequence({
    value: [
      new asn1js.Sequence({ value: c.trust_purposes.map(p => oid(EKU_OID[p])) }),
      new asn1js.Constructed({ idBlock: { tagClass: 3, tagNumber: 0 }, value: rejected(c.trust_purposes).map(oid) }),
      new asn1js.Utf8String({ value: extractCN(c.subject) })
    ]
  }).toBER(false);
}

export function buildOpenSSLTrusted(certs: PurposeCert[]): string {
  return certs.map(c => {
    const der = pemToDer(c.pem);
    const aux = new Uint8Array(certAux(c));
    const both = new Uint8Array(der.length + aux.length);
    both.set(der);
    both.set(aux, der.length);
    return `# ${c.subject}\n# Trusted for: ${c.trust_purposes.join(", ")}\n${pemBlock("TRUSTED CERTIFICATE", both)}`;
  }).join("\n");
}

/** p11-kit persist format quoting: printable ASCII as is, everything else %XX. */
function p11Quote(text: string): string {
  return `"${Array.from(new TextEncoder().encode(text), b =>
    b >= 0x20 && b < 0x7f && b !== 0x22 && b !== 0x25 && b !== 0x5c ? String.fromCharCode(b) : `%${b.toString(16).padStart(2, "0")}`
  ).join("")}"`;
}

const p11Bytes = (der: ArrayBuffer) => `"${Array.from(new Uint8Array(der), b => `%${b.toString(16).padStart(2, "0")}`).join("")}"`;

export function buildP11Kit(certs: PurposeCert[]): string {
  return certs.map(c => {
    const label = p11Quote(extractCN(c.subject));
    const spki = new x509.X509Certificate(c.pem).publicKey.rawData;
    // Extension ::= SEQUENCE { extnID 2.5.29.37, critical TRUE, extnValue OCTET STRING (ExtKeyUsageSyntax) }
    const ekuList = new asn1js.Sequence({ value: c.trust_purposes.map(p => oid(EKU_OID[p])) }).toBER(false);
    const eku = new asn1js.Sequence({
      value: [oid("2.5.29.37"), new asn1js.Boolean({ value: true }), new asn1js.OctetString({ valueHex: ekuList })]
    }).toBER(false);
    return [
      "[p11-kit-object-v1]",
      `label: ${label}`,
      "class: certificate",
      "certificate-type: x-509",
      "trusted: true",
      "modifiable: false",
      pemBlock("CERTIFICATE", pemToDer(c.pem)).trimEnd(),
      "",
      "[p11-kit-object-v1]",
      `label: ${label}`,
      "class: x-certificate-extension",
      "object-id: 2.5.29.37",
      `value: ${p11Bytes(eku)}`,
      "modifiable: false",
      pemBlock("PUBLIC KEY", spki).trimEnd(),
      ""
    ].join("\n");
  }).join("\n");
}
