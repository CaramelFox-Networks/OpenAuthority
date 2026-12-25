/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

import { errorMessage } from "../utils/errors";

/**
 * Do `work` for each CA. One that fails must not keep the others from their
 * turn, now or on every later run: the rest are done first, and then the
 * failures are thrown together, so the cron step still reports them.
 */
export async function forEachCA<T extends { id: number }>(
  what: string, cas: readonly T[], work: (ca: T) => Promise<void>
): Promise<void> {
  const failures: string[] = [];
  for (const ca of cas) {
    try {
      await work(ca);
    } catch (e) {
      console.error(`${what} failed for CA ${ca.id}:`, e);
      failures.push(`CA ${ca.id}: ${errorMessage(e)}`);
    }
  }
  if (failures.length > 0) {
    throw new Error(`${what} failed for ${failures.length} CA(s): ${failures.slice(0, 5).join("; ")}${failures.length > 5 ? "; ..." : ""}`);
  }
}
