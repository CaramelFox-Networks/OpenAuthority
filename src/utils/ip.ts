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

// ============================================================
// IP ADDRESS / CIDR UTILITIES
// ============================================================

export type IPVersion = 4 | 6;

export interface IPRange {
  version: IPVersion;
  /** Network address (host bits cleared) */
  start: bigint;
  /** Last address in the range */
  end: bigint;
  prefixLength: number;
  /** Canonical "network/prefix" form, e.g. "10.0.0.0/8" or "2001:db8::/32" */
  cidr: string;
}

const BITS: Record<IPVersion, number> = { 4: 32, 6: 128 };

function bytesToBigInt(bytes: Uint8Array): bigint {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

export function parseIPv4(text: string): bigint {
  const parts = text.split('.');
  if (parts.length !== 4) throw new Error(`Invalid IPv4 address: ${text}`);

  let v = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) throw new Error(`Invalid IPv4 address: ${text}`);
    const n = Number(part);
    if (n > 255) throw new Error(`Invalid IPv4 address: ${text}`);
    v = (v << 8n) | BigInt(n);
  }
  return v;
}

export function parseIPv6(text: string): bigint {
  if (!/^[0-9a-fA-F:]+$/.test(text)) {
    throw new Error(`Invalid IPv6 address: ${text}`);
  }

  const halves = text.split('::');
  if (halves.length > 2) throw new Error(`Invalid IPv6 address: ${text}`);

  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - left.length - right.length;

  if (halves.length === 1 ? missing !== 0 : missing < 1) {
    throw new Error(`Invalid IPv6 address: ${text}`);
  }

  const groups = [...left, ...Array(halves.length === 2 ? missing : 0).fill('0'), ...right];

  let v = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) throw new Error(`Invalid IPv6 address: ${text}`);
    v = (v << 16n) | BigInt(parseInt(g, 16));
  }
  return v;
}

export function parseIP(text: string): { version: IPVersion; value: bigint } {
  return text.includes(':')
    ? { version: 6, value: parseIPv6(text) }
    : { version: 4, value: parseIPv4(text) };
}

export function formatIP(version: IPVersion, value: bigint): string {
  if (version === 4) {
    return [24n, 16n, 8n, 0n].map(s => String((value >> s) & 0xffn)).join('.');
  }

  const groups: string[] = [];
  for (let i = 7; i >= 0; i--) {
    groups.push(((value >> BigInt(i * 16)) & 0xffffn).toString(16));
  }

  // RFC 5952: compress the longest run (length >= 2) of zero groups
  let bestStart = -1, bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== '0') { i++; continue; }
    let j = i;
    while (j < 8 && groups[j] === '0') j++;
    if (j - i > bestLen && j - i >= 2) { bestStart = i; bestLen = j - i; }
    i = j;
  }

  if (bestStart === -1) return groups.join(':');
  return `${groups.slice(0, bestStart).join(':')}::${groups.slice(bestStart + bestLen).join(':')}`;
}

function makeRange(version: IPVersion, address: bigint, prefixLength: number): IPRange {
  const bits = BITS[version];
  const hostBits = BigInt(bits - prefixLength);
  const all = (1n << BigInt(bits)) - 1n;
  const mask = all ^ ((1n << hostBits) - 1n);
  const start = address & mask;
  const end = start | ((1n << hostBits) - 1n);

  return {
    version,
    start,
    end,
    prefixLength,
    cidr: `${formatIP(version, start)}/${prefixLength}`
  };
}

/**
 * Parse "address/prefix" text. Host bits are cleared, matching how
 * RFC 5280 clients (OpenSSL, Go, NSS) compare against a constraint.
 */
export function parseCIDR(text: string): IPRange {
  const slash = text.indexOf('/');
  if (slash === -1) throw new Error(`Invalid CIDR (missing prefix): ${text}`);

  const { version, value } = parseIP(text.slice(0, slash));
  const prefixText = text.slice(slash + 1);

  if (!/^\d{1,3}$/.test(prefixText)) throw new Error(`Invalid CIDR prefix: ${text}`);
  const prefixLength = Number(prefixText);
  if (prefixLength > BITS[version]) throw new Error(`Invalid CIDR prefix: ${text}`);

  return makeRange(version, value, prefixLength);
}

/**
 * Decode an X.509 NameConstraints iPAddress value (RFC 5280 §4.2.1.10):
 * 8 bytes (IPv4 address + mask) or 32 bytes (IPv6 address + mask).
 *
 * Throws on any other length or on a non-contiguous mask: a mask such as
 * 255.0.255.0 cannot be represented as a single CIDR range, and treating
 * it as one would mis-state what the constraint actually permits.
 */
export function ipRangeFromConstraintBytes(bytes: Uint8Array): IPRange {
  let version: IPVersion;
  if (bytes.length === 8) version = 4;
  else if (bytes.length === 32) version = 6;
  else throw new Error(`Invalid iPAddress name constraint length: ${bytes.length} bytes (expected 8 or 32)`);

  const half = bytes.length / 2;
  if (version === 6 && bytes.slice(0, 12).every((b, i) => b === (i < 10 ? 0 : 0xff))) {
    throw new Error("IPv4-mapped IPv6 address in iPAddress name constraint (use an IPv4 range)");
  }
  const address = bytesToBigInt(bytes.slice(0, half));
  const mask = bytesToBigInt(bytes.slice(half));
  const bits = BITS[version];

  // Contiguous mask: ones followed by zeros, i.e. ~mask + 1 is a power of two
  const inverted = ((1n << BigInt(bits)) - 1n) ^ mask;
  if ((inverted & (inverted + 1n)) !== 0n) {
    throw new Error('Non-contiguous subnet mask in iPAddress name constraint');
  }

  let prefixLength = 0;
  for (let m = mask; m > 0n; m = (m << 1n) & ((1n << BigInt(bits)) - 1n)) prefixLength++;

  return makeRange(version, address, prefixLength);
}

/** True if `outer` contains every address of `inner`. */
export function rangeCovers(
  outer: { version: IPVersion; start: bigint; end: bigint },
  inner: { version: IPVersion; start: bigint; end: bigint }
): boolean {
  return outer.version === inner.version && outer.start <= inner.start && outer.end >= inner.end;
}
