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
// FEEDS (Atom and JSON Feed)
// ============================================================
//
//   /api/feeds/domain/<domain>.atom|.json   CAs whose permitted names reach into a domain:
//                                           every enrollment and status change, from the log
//   /api/feeds/trust-store.atom|.json       CAs added to and removed from the trust store,
//                                           from one release to the next
//
// So a domain owner can subscribe in any feed reader and learn when a CA
// claims a name under their domain. Everything comes from the public log
// and releases; there is nothing to sign up for.

import { Env, CertificateAuthority } from "../types";
import { STATUS_EVENTS } from "../trust/log-eligibility";
import { validateDomainStrict, cachedResponse } from "../utils";
import { createMerkleStore } from "../merkle/store";

export const FEED_ITEMS = 50;
/** Releases scanned for the trust-store feed (one per checkpoint, so most have no changes). */
export const FEED_RELEASES_SCANNED = 500;

export interface FeedItem {
  id: string;
  title: string;
  content: string;
  url: string;
  date: string;
}

export interface Feed {
  id: string;
  title: string;
  description: string;
  url: string;         // the feed's own URL, without the extension
  homePage: string;
  updated: string;
  items: FeedItem[];
}

const apiBase = (env: Env) => (env.PUBLIC_API_URL || "https://openauthority.dev/api").replace(/\/$/, "");
const tag = (path: string) => `tag:openauthority.dev,2026:${path}`;

const xml = (s: string) => s.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[c]!)
  // Characters XML 1.0 can't carry at all (deliberately control characters)
  // eslint-disable-next-line no-control-regex
  .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F￾￿]/g, "�");

export function atom(feed: Feed): string {
  const entry = (i: FeedItem) => `  <entry>
    <id>${xml(i.id)}</id>
    <title>${xml(i.title)}</title>
    <updated>${xml(i.date)}</updated>
    <link rel="alternate" href="${xml(i.url)}"/>
    <content type="text">${xml(i.content)}</content>
  </entry>`;
  return `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>${xml(feed.id)}</id>
  <title>${xml(feed.title)}</title>
  <subtitle>${xml(feed.description)}</subtitle>
  <updated>${xml(feed.updated)}</updated>
  <link rel="self" href="${xml(feed.url)}.atom"/>
  <link rel="alternate" href="${xml(feed.homePage)}"/>
  <author><name>OpenAuthority</name></author>
${feed.items.map(entry).join("\n")}
</feed>
`;
}

export function jsonFeed(feed: Feed): string {
  return JSON.stringify({
    version: "https://jsonfeed.org/version/1.1",
    title: feed.title,
    description: feed.description,
    home_page_url: feed.homePage,
    feed_url: `${feed.url}.json`,
    items: feed.items.map(i => ({ id: i.id, url: i.url, title: i.title, content_text: i.content, date_published: i.date }))
  }, null, 2);
}

/**
 * Whether a permitted dNSName constraint reaches any name in `domain`'s
 * subtree: it covers the domain or an ancestor ("example.com", ".com", or
 * "" for every name), or a name below it ("shop.example.com").
 */
export function constraintTouchesDomain(constraint: string, domain: string): boolean {
  const base = constraint.toLowerCase().replace(/^\./, "").replace(/\.$/, "");
  return base === "" || base === domain || domain.endsWith(`.${base}`) || base.endsWith(`.${domain}`);
}

const EVENT_TITLES: Record<string, string> = {
  certificate_added: "enrolled (probationary)",
  certificate_promoted: "joined the trust store",
  certificate_revoked: "revoked",
  certificate_expired: "expired",
  certificate_reinstated: "reinstated",
  certificate_superseded: "replaced by a re-enrolled certificate",
  certificate_reenrolled: "re-enrolled with a new certificate",
  constraints_reevaluated: "name constraints re-evaluated"
};

function permittedNames(ca: Pick<CertificateAuthority, "name_constraints_dns">): string[] {
  try {
    const v = JSON.parse(ca.name_constraints_dns);
    return Array.isArray(v) ? v.map(String) : [];
  } catch {
    return [];
  }
}

export async function domainFeed(env: Env, domain: string): Promise<Feed> {
  const api = apiBase(env);
  const { results: cas } = await env.DB.prepare(
    "SELECT id, subject, name_constraints_dns FROM certificate_authorities"
  ).all<Pick<CertificateAuthority, "id" | "subject" | "name_constraints_dns">>();
  const matching = new Map(cas
    .map(ca => [ca.id, { ...ca, names: permittedNames(ca).filter(n => constraintTouchesDomain(n, domain)) }] as const)
    .filter(([, ca]) => ca.names.length > 0));

  let items: FeedItem[] = [];
  if (matching.size > 0) {
    const ids = [...matching.keys()];
    const { results } = await env.DB.prepare(`
      SELECT id, ca_id, check_type, details, checked_at, tree_position FROM verification_log
      WHERE ca_id IN (${ids.map(() => "?").join(", ")})
        AND check_type IN (${STATUS_EVENTS.map(() => "?").join(", ")})
        AND leaf_hash IS NOT NULL
      ORDER BY tree_position DESC LIMIT ${FEED_ITEMS}
    `).bind(...ids, ...STATUS_EVENTS).all<{ id: number; ca_id: number; check_type: string; details: string; checked_at: string; tree_position: number }>();
    items = results.map(e => {
      const ca = matching.get(e.ca_id)!;
      return {
        id: tag(`log/${e.tree_position}`),
        title: `CA ${e.ca_id} ${EVENT_TITLES[e.check_type] ?? e.check_type}: ${ca.subject}`,
        content: `${e.details}\n\nPermitted names that reach ${domain}: ${ca.names.join(", ")}\n` +
                 `Log entry ${e.id} at position ${e.tree_position}: ${api}/transparency/proof/${e.id}`,
        url: `${api}/certificate/${e.ca_id}`,
        date: e.checked_at
      };
    });
  }
  return {
    id: tag(`feeds/domain/${domain}`),
    title: `OpenAuthority: CAs for ${domain}`,
    description: `Enrollments and status changes of CAs whose name constraints permit names in ${domain}, from the OpenAuthority transparency log.`,
    url: `${api}/feeds/domain/${domain}`,
    homePage: `${api}/certificates?search=${encodeURIComponent(domain)}`,
    updated: items[0]?.date ?? "1970-01-01T00:00:00.000Z",
    items
  };
}

export async function trustStoreFeed(env: Env): Promise<Feed> {
  const api = apiBase(env);
  const { results: releases } = await env.DB.prepare(`
    SELECT id, checkpoint_id, created_at FROM trust_store_releases ORDER BY checkpoint_id DESC LIMIT ${FEED_RELEASES_SCANNED + 1}
  `).all<{ id: number; checkpoint_id: number; created_at: string }>();
  const members = new Map<number, Set<string>>(releases.map(r => [r.id, new Set<string>()]));
  // Fingerprints of the scanned releases, a few at a time (D1 limits bound parameters)
  for (let i = 0; i < releases.length; i += 90) {
    const chunk = releases.slice(i, i + 90).map(r => r.id);
    const { results } = await env.DB.prepare(`
      SELECT release_id, fingerprint_sha256 FROM trust_store_release_certificates WHERE release_id IN (${chunk.map(() => "?").join(", ")})
    `).bind(...chunk).all<{ release_id: number; fingerprint_sha256: string }>();
    for (const r of results) members.get(r.release_id)!.add(r.fingerprint_sha256);
  }
  const { results: cas } = await env.DB.prepare(
    "SELECT id, subject, fingerprint_sha256 FROM certificate_authorities"
  ).all<{ id: number; subject: string; fingerprint_sha256: string }>();
  const byFp = new Map(cas.map(c => [c.fingerprint_sha256, c]));
  const describe = (fp: string) => {
    const ca = byFp.get(fp);
    return ca ? `CA ${ca.id}: ${ca.subject} (sha256 ${fp})` : `sha256 ${fp}`;
  };

  const items: FeedItem[] = [];
  // Newest first; the oldest scanned release only serves as the baseline for the next one
  for (let i = 0; i + 1 < releases.length && items.length < FEED_ITEMS; i++) {
    const r = releases[i], now = members.get(r.id)!, before = members.get(releases[i + 1].id)!;
    const added = [...now].filter(fp => !before.has(fp)).sort();
    const removed = [...before].filter(fp => !now.has(fp)).sort();
    if (added.length === 0 && removed.length === 0) continue;
    const parts = [added.length ? `${added.length} added` : "", removed.length ? `${removed.length} removed` : ""].filter(Boolean);
    items.push({
      id: tag(`releases/${r.checkpoint_id}`),
      title: `Trust store release for checkpoint ${r.checkpoint_id}: ${parts.join(", ")} (${now.size} CAs)`,
      content: [...added.map(fp => `Added: ${describe(fp)}`), ...removed.map(fp => `Removed: ${describe(fp)}`)].join("\n"),
      url: `${api}/export?format=json`,
      date: r.created_at
    });
  }
  return {
    id: tag("feeds/trust-store"),
    title: "OpenAuthority: trust store changes",
    description: "CAs added to and removed from the OpenAuthority trust store, release by release.",
    url: `${api}/feeds/trust-store`,
    homePage: `${api}/export?format=json`,
    updated: items[0]?.date ?? releases[0]?.created_at ?? "1970-01-01T00:00:00.000Z",
    items
  };
}

function render(feed: Feed, format: "atom" | "json", corsHeaders: Record<string, string>): Response {
  return new Response(format === "atom" ? atom(feed) : jsonFeed(feed), {
    headers: {
      ...corsHeaders,
      "Content-Type": format === "atom" ? "application/atom+xml; charset=utf-8" : "application/feed+json; charset=utf-8",
      "Cache-Control": "public, max-age=300"
    }
  });
}

export async function handleFeedRoutes(request: Request, env: Env, corsHeaders: Record<string, string>): Promise<Response | null> {
  if (request.method !== "GET") return null;
  const url = new URL(request.url);
  const json = { ...corsHeaders, "Content-Type": "application/json" };

  const ts = /^\/api\/feeds\/trust-store\.(atom|json)$/.exec(url.pathname);
  if (ts) {
    const latest = await env.DB.prepare("SELECT MAX(id) AS id FROM trust_store_releases").first<{ id: number | null }>();
    return cachedResponse(`feed:trust-store:${ts[1]}:${latest?.id ?? 0}`, 300,
      async () => render(await trustStoreFeed(env), ts[1] as "atom" | "json", corsHeaders));
  }

  const d = /^\/api\/feeds\/domain\/([^/]+)\.(atom|json)$/.exec(url.pathname);
  if (d) {
    let raw: string;
    try { raw = decodeURIComponent(d[1]); } catch { raw = ""; }
    const v = validateDomainStrict(raw);
    if (!v.isValid) {
      return new Response(JSON.stringify({ error: `Invalid domain: ${v.error}` }), { status: 400, headers: json });
    }
    const size = await createMerkleStore(env).size();
    return cachedResponse(`feed:domain:${v.normalized}:${d[2]}:${size}`, 300,
      async () => render(await domainFeed(env, v.normalized), d[2] as "atom" | "json", corsHeaders));
  }
  return null;
}
