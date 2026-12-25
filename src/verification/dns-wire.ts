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

// DNS wire format: building queries, and a bounds-checked parser for TXT
// answers (RFC 1035). Every offset is checked before it is read.

// ============================================================================
// DNS PARSER HARDENING: Constants & Limits
// ============================================================================

const DNS_LIMITS = {
  MAX_PACKET_SIZE: 4096,
  MAX_QUESTIONS: 4,
  MAX_ANSWERS: 64,
  MAX_LABEL_LENGTH: 63,
  MAX_NAME_LENGTH: 255,
  DNS_HEADER_SIZE: 12,
} as const;

// ============================================================================
// DNS PARSER HARDENING: Error Type
// ============================================================================

export class DNSParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DNSParseError';
  }
}

/** A well-formed response whose RCODE is an error (anything but NOERROR and NXDOMAIN). */
export class DNSRcodeError extends DNSParseError {
  constructor(readonly rcode: number) {
    super(`DNS server returned error RCODE: ${rcode}`);
    this.name = 'DNSRcodeError';
  }
}

/** RCODE 2: the resolver couldn't get an answer (upstream timeout, DNSSEC failure, lame delegation). */
export const RCODE_SERVFAIL = 2;

// ============================================================================
// DNS PARSER HARDENING: Bounds Validation Helper
// ============================================================================

// Offsets and counts are always non-negative here: they are built from
// unsigned packet bytes, starting at the end of the fixed header.
function requireBytes(
  offset: number,
  needed: number,
  length: number,
  context: string
): void {
  if (offset + needed > length) {
    throw new DNSParseError(
      `Truncated DNS packet: need ${needed} bytes at offset ${offset}, ` +
      `but only ${length - offset} available (${context})`
    );
  }
}

// ============================================================================
// DNS QUERY BUILDING
// ============================================================================

export function buildDNSQuery(domain: string, recordType: number): { query: Uint8Array; id: number; question: Uint8Array } {
  const parts: number[] = [];

  const bytes = new Uint16Array(1);
  crypto.getRandomValues(bytes);
  const id = bytes[0];
  parts.push((id >> 8) & 0xff, id & 0xff);
  // Flags: RD, plus AD (RFC 6840 §5.7: ask the resolver to report validation)
  parts.push(0x01, 0x20);
  parts.push(0x00, 0x01); // QDCOUNT
  parts.push(0x00, 0x00); // ANCOUNT
  parts.push(0x00, 0x00); // NSCOUNT
  parts.push(0x00, 0x01); // ARCOUNT: the EDNS0 OPT record below

  // The root is the empty name; a trailing dot is allowed.
  const labels = domain.replace(/\.$/, '').split('.').filter(l => l.length > 0);
  for (const label of labels) {
    parts.push(label.length);
    for (const char of label) {
      parts.push(char.charCodeAt(0));
    }
  }
  parts.push(0x00);

  parts.push((recordType >> 8) & 0xff, recordType & 0xff);
  parts.push(0x00, 0x01);
  const question = new Uint8Array(parts.slice(DNS_LIMITS.DNS_HEADER_SIZE));

  // EDNS0 OPT (RFC 6891) with the DO bit (RFC 3225), so signed zones return
  // RRSIGs that are kept in the evidence.
  parts.push(0x00);             // root name
  parts.push(0x00, 0x29);       // TYPE OPT
  parts.push(0x10, 0x00);       // UDP payload size 4096
  parts.push(0x00, 0x00, 0x80, 0x00); // ext RCODE 0, version 0, DO=1
  parts.push(0x00, 0x00);       // RDLENGTH 0

  return { query: new Uint8Array(parts), id, question };
}

// ============================================================================
// DNS PARSER HARDENING: Safe Name Skipping
// ============================================================================

function skipDNSName(data: Uint8Array, offset: number): number {
  let totalLength = 0;

  while (offset < data.length) {
    const len = data[offset];

    if (len === 0) {
      return offset + 1;
    }

    if ((len & 0xc0) === 0xc0) {
      requireBytes(offset, 2, data.length, 'compression pointer');
      return offset + 2;
    }

    if (len > DNS_LIMITS.MAX_LABEL_LENGTH) {
      throw new DNSParseError(
        `Invalid label length ${len} exceeds maximum of ${DNS_LIMITS.MAX_LABEL_LENGTH}`
      );
    }

    requireBytes(offset, len + 1, data.length, 'name label data');

    totalLength += len + 1;
    if (totalLength > DNS_LIMITS.MAX_NAME_LENGTH) {
      throw new DNSParseError(
        `Name length ${totalLength} exceeds maximum of ${DNS_LIMITS.MAX_NAME_LENGTH}`
      );
    }

    // The name-length limit above also bounds this loop.
    offset += len + 1;
  }

  return offset;
}

// ============================================================================
// DNS PARSER HARDENING: Safe TXT Response Parsing
// ============================================================================

export interface ParsedTXTResponse { records: string[]; authenticated: boolean; signatures: number }

const lowerOctet = (c: number) => c >= 0x41 && c <= 0x5a ? c + 0x20 : c;

/**
 * Parse a response, to the query with this ID and question if they're given. The client and the monitor only count an
 * answer to the question that was asked, so one that doesn't repeat it (in any case) is refused here too.
 */
export function parseDNSTXTResponse(data: Uint8Array, expectedId?: number, question?: Uint8Array): ParsedTXTResponse {
  const results: string[] = [];
  let signatures = 0;

  if (data.length > DNS_LIMITS.MAX_PACKET_SIZE) {
    throw new DNSParseError(
      `DNS packet size ${data.length} exceeds maximum of ${DNS_LIMITS.MAX_PACKET_SIZE}`
    );
  }

  if (data.length < DNS_LIMITS.DNS_HEADER_SIZE) {
    throw new DNSParseError(
      `Invalid DNS response: too short (${data.length} bytes, minimum ${DNS_LIMITS.DNS_HEADER_SIZE})`
    );
  }

  // Validate transaction ID
  const responseId = (data[0] << 8) | data[1];
  if (expectedId !== undefined && responseId !== expectedId) {
    throw new DNSParseError(
      `DNS transaction ID mismatch: expected ${expectedId}, got ${responseId}`
    );
  }

  const flags = (data[2] << 8) | data[3];

  // Validate QR bit (bit 15) - must be 1 for response
  const isResponse = (flags & 0x8000) !== 0;
  if (!isResponse) {
    throw new DNSParseError('Expected DNS response (QR=1), got query (QR=0)');
  }

  // Validate opcode (bits 11-14) - must be 0 for standard query
  const opcode = (flags >> 11) & 0x0f;
  if (opcode !== 0) {
    throw new DNSParseError(`Unexpected DNS opcode: ${opcode}, expected 0 (QUERY)`);
  }

  // Check TC (truncation) flag (bit 9)
  const isTruncated = (flags & 0x0200) !== 0;
  if (isTruncated) {
    console.warn('DNS response has TC (truncation) flag set');
  }

  const rcode = flags & 0x000f;
  if (rcode !== 0 && rcode !== 3) {
    throw new DNSRcodeError(rcode);
  }

  const qdcount = (data[4] << 8) | data[5];
  const ancount = (data[6] << 8) | data[7];

  if (qdcount > DNS_LIMITS.MAX_QUESTIONS) {
    throw new DNSParseError(
      `Suspicious DNS packet: ${qdcount} questions exceeds limit of ${DNS_LIMITS.MAX_QUESTIONS}`
    );
  }

  if (ancount > DNS_LIMITS.MAX_ANSWERS) {
    throw new DNSParseError(
      `Suspicious DNS packet: ${ancount} answers exceeds limit of ${DNS_LIMITS.MAX_ANSWERS}`
    );
  }

  let offset: number = DNS_LIMITS.DNS_HEADER_SIZE;

  for (let i = 0; i < qdcount; i++) {
    offset = skipDNSName(data, offset);
    requireBytes(offset, 4, data.length, 'question QTYPE/QCLASS');
    offset += 4;
  }
  if (question && (qdcount !== 1 || !question.every((c, i) => lowerOctet(c) === lowerOctet(data[DNS_LIMITS.DNS_HEADER_SIZE + i])))) {
    throw new DNSParseError('DNS response is not to the question that was asked');
  }

  for (let i = 0; i < ancount; i++) {
    offset = skipDNSName(data, offset);
    requireBytes(offset, 10, data.length, 'resource record header');

    const type = (data[offset] << 8) | data[offset + 1];
    const rdlength = (data[offset + 8] << 8) | data[offset + 9];

    offset += 10;
    requireBytes(offset, rdlength, data.length, 'resource record RDATA');

    if (type === 46) signatures++; // RRSIG
    if (type === 16) {
      const txtValue = parseTXTRdata(data, offset, rdlength);
      if (txtValue) {
        results.push(txtValue);
      }
    }

    offset += rdlength;
  }

  return { records: results, authenticated: (flags & 0x0020) !== 0, signatures };
}

// ============================================================================
// TXT RDATA PARSING
// ============================================================================

function parseTXTRdata(
  data: Uint8Array,
  rdataOffset: number,
  rdlength: number
): string {
  const rdataEnd = rdataOffset + rdlength;
  let txtOffset = rdataOffset;
  const chunks: Uint8Array[] = [];

  requireBytes(rdataOffset, rdlength, data.length, 'TXT RDATA region');

  // Each <character-string> is one length byte (so at most 255) and that
  // many bytes, and must end within the RDATA; the RDATA region itself was
  // bounds-checked above, so the loop ends exactly at rdataEnd.
  while (txtOffset < rdataEnd) {
    const txtLen = data[txtOffset++];

    if (txtOffset + txtLen > rdataEnd) {
      throw new DNSParseError(
        `TXT string length ${txtLen} exceeds remaining RDATA (${rdataEnd - txtOffset} bytes)`
      );
    }

    chunks.push(data.slice(txtOffset, txtOffset + txtLen));
    txtOffset += txtLen;
  }

  // Single decode operation for all chunks
  const totalLength = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const combined = new Uint8Array(totalLength);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.length;
  }

  return new TextDecoder("utf-8", { fatal: false, ignoreBOM: true }).decode(combined);
}
