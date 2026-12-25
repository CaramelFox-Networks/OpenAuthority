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

import { RATE_LIMIT_MAX_REQUESTS, RATE_LIMIT_WINDOW_SECONDS } from "../config/constants";
import { Env } from "../types";
import { ensureSchema } from "../db/schema";
import { parseCIDR } from "./ip";

// Fixed-window upload limit, counted in D1 with one atomic upsert: the
// read-and-increment happens inside a single statement, so concurrent
// requests can't all read the same count and slip past the limit (as they
// could with the earlier KV get-then-put). Client addresses are stored only
// as SHA-256 hashes. An IPv6 client is counted by its /64, the block one
// subscriber gets: by single address, it could use a new one per request.

function clientNetwork(ip: string): string {
  if (!ip.includes(":")) return ip;
  try {
    return parseCIDR(`${ip}/64`).cidr;
  } catch {
    return ip;   // a form parseCIDR doesn't read, such as ::ffff:192.0.2.1
  }
}

async function clientKey(bucket: string, ip: string): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`${bucket}:${clientNetwork(ip)}`));
  return `${bucket}:` + [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}

/** Count a request from `ip` in `bucket` ("upload" by default), allowing `max` per window. */
export async function checkRateLimit(
  env: Env,
  ip: string,
  nowMs: number = Date.now(),
  bucket = "upload",
  max = RATE_LIMIT_MAX_REQUESTS
): Promise<{ allowed: boolean; remaining: number }> {
  await ensureSchema(env);
  const now = Math.floor(nowMs / 1000);
  const row = await env.DB.prepare(`
    INSERT INTO rate_limits (key, window_start, count) VALUES (?1, ?2, 1)
    ON CONFLICT(key) DO UPDATE SET
      count = CASE WHEN window_start <= ?3 THEN 1 ELSE count + 1 END,
      window_start = CASE WHEN window_start <= ?3 THEN ?2 ELSE window_start END
    RETURNING count
  `).bind(await clientKey(bucket, ip), now, now - RATE_LIMIT_WINDOW_SECONDS).first<{ count: number }>();

  const count = row?.count ?? Number.MAX_SAFE_INTEGER;
  return {
    allowed: count <= max,
    remaining: Math.max(max - count, 0)
  };
}

/** Delete counters from windows that have ended. */
export async function pruneRateLimits(env: Env, nowMs: number = Date.now()): Promise<void> {
  await ensureSchema(env);
  await env.DB.prepare("DELETE FROM rate_limits WHERE window_start <= ?")
    .bind(Math.floor(nowMs / 1000) - RATE_LIMIT_WINDOW_SECONDS).run();
}
