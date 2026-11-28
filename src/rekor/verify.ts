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

export async function verifyRekorEntry(
  uuid: string,
  expectedHash: string,
  expectedPublicKeyB64?: string
): Promise<{ valid: boolean; error?: string }> {
  const REKOR_URL = "https://rekor.sigstore.dev";

  // UUIDs are a 64-hex leaf hash, optionally prefixed with a 16-hex tree ID.
  if (!/^([0-9a-f]{16})?[0-9a-f]{64}$/.test(uuid)) {
    return { valid: false, error: "Invalid Rekor UUID" };
  }
  if (!/^[0-9a-f]{64}$/.test(expectedHash)) {
    return { valid: false, error: "Invalid hash" };
  }

  try {
    const response = await fetch(`${REKOR_URL}/api/v1/log/entries/${uuid}`);

    if (!response.ok) {
      return { valid: false, error: `Entry not found: ${response.status}` };
    }

    const result = await response.json() as Record<string, any>;
    const entryData = result[uuid];

    const body = JSON.parse(atob(entryData.body));
    const storedHash = body.spec?.data?.hash?.value;

    if (storedHash !== expectedHash) {
      return { valid: false, error: 'Hash mismatch' };
    }

    // The entry must be signed with this log's key, not just mention the hash.
    if (expectedPublicKeyB64) {
      const pem = atob(body.spec?.signature?.publicKey?.content ?? "");
      const der = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
      if (der !== expectedPublicKeyB64.replace(/\s+/g, "")) {
        return { valid: false, error: 'Entry is not signed with this log\'s key' };
      }
    }

    return { valid: true };
  } catch (e: unknown) {
    return { valid: false, error: `Verification failed: ${e}` };
  }
}
