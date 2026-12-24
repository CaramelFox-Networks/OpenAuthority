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

import { CONTROL_CHARACTERS } from "./form";

export function pemToDer(pem: string): Uint8Array {
  const base64 = pem
    .replace(/-----BEGIN CERTIFICATE-----/g, '')
    .replace(/-----END CERTIFICATE-----/g, '')
    .replace(/\s/g, '');

  const binaryString = atob(base64);
  const bytes = new Uint8Array(binaryString.length);
  for (let i = 0; i < binaryString.length; i++) {
    bytes[i] = binaryString.charCodeAt(i);
  }
  return bytes;
}

/** A PEM block, in lines of 64 characters, without a line break at its end. */
export function toPem(label: string, der: Uint8Array | ArrayBuffer): string {
  let binary = "";
  for (const byte of new Uint8Array(der)) binary += String.fromCharCode(byte);
  return `-----BEGIN ${label}-----\n${btoa(binary).replace(/(.{64})(?=.)/g, "$1\n")}\n-----END ${label}-----`;
}

/**
 * Text for a comment line above a certificate. A certificate with a control
 * character in its subject is refused (form.ts), so this changes nothing; if one
 * got here anyway, a line break in it must not start another PEM block.
 */
export function commentLine(text: string): string {
  return text.replace(new RegExp(CONTROL_CHARACTERS, "g"), " ");
}

export function extractCN(subject: string): string {
  const match = subject.match(/CN=([^,]+)/);
  return match ? match[1] : subject;
}