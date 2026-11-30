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

import { Env, AuditEventType } from "../types";
import { extractCN } from "../certificates";

// ============================================================
// DISCORD NOTIFICATIONS
// ============================================================
//
// One message per append (up to 10 embeds each), so a cron run or an upload
// doesn't trip Discord's webhook rate limit. Every embed links to the
// certificate and, for checks, to the stored evidence, so an alert can be
// verified in one click.
//
// Settings (all optional):
//   DISCORD_WEBHOOK_URL  where to post; nothing is sent without it
//   DISCORD_NOTIFY       "all" (default) or "changes": only failed checks and
//                        status changes, not every successful daily check
//   PUBLIC_API_URL       base for links (default https://openauthority.dev/api)

export interface NotificationEvent {
  caId: number;
  checkType: AuditEventType;
  /** The log entry's target: a certificate subject, a domain or an IP range */
  target: string;
  success: boolean;
  details: string;
  treePosition: number;
}

interface EventStyle { title: string; color: number; emoji: string }

const GREEN = 0x57F287, BLURPLE = 0x5865F2, RED = 0xED4245, YELLOW = 0xFEE75C, GREY = 0x99AAB5;

function style(e: NotificationEvent): EventStyle | null {
  switch (e.checkType) {
    case "certificate_added": return { title: "CA submitted (probationary)", color: GREEN, emoji: "🆕" };
    case "certificate_promoted": return { title: "CA promoted to active", color: BLURPLE, emoji: "⬆️" };
    case "certificate_revoked": return { title: "CA revoked", color: RED, emoji: "🚫" };
    case "certificate_reinstated": return { title: "CA reinstated", color: GREEN, emoji: "♻️" };
    case "constraints_reevaluated":
      return { title: "Constraints corrected: CA back on probation", color: YELLOW, emoji: "🔁" };
    case "certificate_expired": return { title: "CA expired", color: GREY, emoji: "⌛" };
    case "certificate_reenrolled": return { title: "CA re-enrolled (narrower certificate, same key)", color: BLURPLE, emoji: "🔄" };
    case "certificate_superseded": return { title: "CA superseded by its re-enrolled certificate", color: GREY, emoji: "📦" };
    case "dns": return e.success
      ? { title: "DNS check passed", color: GREEN, emoji: "✅" }
      : { title: "DNS check failed", color: YELLOW, emoji: "⚠️" };
    case "whois": return e.success
      ? { title: "RDAP check passed", color: GREEN, emoji: "✅" }
      : { title: "RDAP check failed", color: YELLOW, emoji: "⚠️" };
    default: return null;   // external_anchor and anything new: not posted
  }
}

/** Successful routine checks; DISCORD_NOTIFY=changes leaves these out. */
const isRoutine = (e: NotificationEvent) => (e.checkType === "dns" || e.checkType === "whois") && e.success;

/**
 * Text from certificates and logs is shown as text: Markdown is escaped so a
 * crafted subject can't render as a link or formatting.
 */
export function escapeMarkdown(text: string): string {
  return text.replace(/[\\`*_~|>#\-[\]()<!@:]/g, c => `\\${c}`);
}

/** Discord rejects empty field values and values over 1024 characters. */
function fieldValue(text: string): string {
  const t = text.trim() === "" ? "—" : text;
  return t.length > 1024 ? t.slice(0, 1021) + "..." : t;
}

const EVIDENCE = /\[evidence sha256:([0-9a-f]{64})\]/;

function embed(e: NotificationEvent, s: EventStyle, api: string) {
  const isCheck = e.checkType === "dns" || e.checkType === "whois";
  const what = isCheck ? (e.checkType === "dns" ? "Domain" : "IP range") : "Certificate";
  const name = isCheck ? e.target : extractCN(e.target);   // extractCN returns the subject itself when it has no CN
  const evidence = EVIDENCE.exec(e.details)?.[1];
  const links = [`[CA ${e.caId}](${api}/certificate/${e.caId})`, `log position ${e.treePosition}`];
  if (evidence) links.push(`[evidence](${api}/evidence/${evidence})`);
  return {
    title: `${s.emoji} ${s.title}`,
    color: s.color,
    fields: [
      { name: what, value: fieldValue(escapeMarkdown(name)), inline: true },
      { name: "Result", value: e.success ? "Success" : "Failed", inline: true },
      { name: "Details", value: fieldValue(escapeMarkdown(e.details.replace(EVIDENCE, "").trim())) },
      { name: "Links", value: links.join(" · ") }
    ],
    timestamp: new Date().toISOString(),
    footer: { text: "OpenAuthority transparency log" }
  };
}

async function post(url: string, body: string): Promise<void> {
  for (let attempt = 0; attempt < 2; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 5000);
    let res: Response;
    try {
      res = await fetch(url, {
        method: "POST", headers: { "Content-Type": "application/json" }, body, signal: controller.signal
      });
    } finally {
      clearTimeout(timer);
    }
    if (res.ok) return;
    if (res.status === 429 && attempt === 0) {
      // Discord says how long to wait; wait at most 5 seconds and try once more.
      const retryAfter = Number((await res.json().catch(() => ({})) as { retry_after?: number }).retry_after);
      await new Promise(r => setTimeout(r, Math.min(Number.isFinite(retryAfter) ? retryAfter : 1, 5) * 1000));
      continue;
    }
    throw new Error(`Discord answered HTTP ${res.status}`);
  }
}

/** Post the events of one log append. Never throws: logging must not depend on Discord. */
export async function sendDiscordNotifications(env: Env, events: NotificationEvent[]): Promise<void> {
  if (!env.DISCORD_WEBHOOK_URL) return;
  const api = (env.PUBLIC_API_URL || "https://openauthority.dev/api").replace(/\/$/, "");
  const onlyChanges = env.DISCORD_NOTIFY === "changes";
  const embeds = events
    .filter(e => !(onlyChanges && isRoutine(e)))
    .map(e => ({ e, s: style(e) }))
    .filter((x): x is { e: NotificationEvent; s: EventStyle } => x.s !== null)
    .map(({ e, s }) => embed(e, s, api));
  for (let i = 0; i < embeds.length; i += 10) {
    try {
      await post(env.DISCORD_WEBHOOK_URL, JSON.stringify({
        embeds: embeds.slice(i, i + 10),
        allowed_mentions: { parse: [] }
      }));
    } catch (e: unknown) {
      console.error("Discord notification failed:", e);
    }
  }
}

/**
 * Post that a cron step started failing or recovered. Never throws.
 * `detail` is the error message (first failure) or how long it was failing.
 */
export async function sendCronAlert(
  env: Env, step: string, kind: "failed" | "recovered", detail: string
): Promise<void> {
  if (!env.DISCORD_WEBHOOK_URL) return;
  const failed = kind === "failed";
  const embed = {
    title: failed ? `🛠️ Cron step failing: ${step}` : `✅ Cron step recovered: ${step}`,
    color: failed ? RED : GREEN,
    description: failed
      ? `The step failed and is retried every cron run (30 minutes). Recovery will be posted.\n` +
        `**Error:** ${escapeMarkdown(detail).slice(0, 1000)}`
      : `Succeeded again ${detail}.`,
    timestamp: new Date().toISOString(),
    footer: { text: "OpenAuthority transparency log" }
  };
  try {
    await post(env.DISCORD_WEBHOOK_URL, JSON.stringify({ embeds: [embed], allowed_mentions: { parse: [] } }));
  } catch (e: unknown) {
    console.error("Discord notification failed:", e);
  }
}
