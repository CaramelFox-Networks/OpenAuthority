/*
 * OpenAuthority
 * Copyright (C) 2026 CaramelFox Networks LLC
 *
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */

// Cloudflare's per-colo Cache API, when available (it isn't in tests or
// `wrangler dev --local` without a zone). Keys are internal URLs built from
// whatever makes a response unique, e.g. the tree size it was computed for.

const CACHE_ORIGIN = "https://cache.openauthority.internal/";

function edgeCache(): Cache | null {
  const c = (globalThis as unknown as { caches?: { default?: Cache } }).caches;
  return c?.default ?? null;
}

export async function cachedResponse(
  key: string,
  ttlSeconds: number,
  produce: () => Promise<Response>
): Promise<Response> {
  const cache = edgeCache();
  const req = new Request(CACHE_ORIGIN + encodeURIComponent(key));
  if (cache) {
    const hit = await cache.match(req);
    if (hit) return hit;
  }
  const res = await produce();
  if (cache && res.ok) {
    const copy = new Response(res.clone().body, res);
    copy.headers.set("Cache-Control", `public, max-age=${ttlSeconds}`);
    try { await cache.put(req, copy); } catch { /* best effort */ }
  }
  return res;
}
