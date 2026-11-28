/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

/** The message of anything thrown, Error or not. */
export function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}
