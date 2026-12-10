// End-to-end harness (see e2e/README.md): runs the bundled Worker (the exact `wrangler deploy` output)
// in Miniflare with a local D1. DNS-over-HTTPS goes either to a fake resolver in this process (the
// default, so a run needs no network) or, with --live, to the real resolvers through the session
// proxy. Every other outbound request is refused and recorded.
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
const require = createRequire(new URL("../package.json", import.meta.url));
const { Miniflare, convertV4MiniflareOptions } = require("miniflare");
const { ProxyAgent, fetch: ufetch } = require("undici");

// The compatibility date production deploys with
const compatibilityDate = readFileSync(new URL("../wrangler.toml", import.meta.url), "utf8")
  .match(/^compatibility_date\s*=\s*"([^"]+)"/m)[1];

// The Worker's cron triggers. A "cron run" here fires every one, housekeeping first, then the log, then the
// backfill: the order of the single schedule they replaced, so promotions reach the same run's checkpoint
const crons = JSON.parse(readFileSync(new URL("../wrangler.toml", import.meta.url), "utf8").match(/^crons = (\[.*\])$/m)[1]);
const CRON_ORDER = ["15 * * * *", "*/30 * * * *", "45 */6 * * *"];
if (JSON.stringify([...crons].sort()) !== JSON.stringify([...CRON_ORDER].sort())) {
  throw new Error(`wrangler.toml's crons ${JSON.stringify(crons)} are not the ones e2e/harness.mjs runs`);
}

/** Fire every cron trigger, as production does over the course of a few hours. */
export async function runCron(worker) {
  for (const cron of CRON_ORDER) await worker.scheduled({ cron, scheduledTime: new Date() });
}

export const ALLOWED_OUTBOUND = new Set(["cloudflare-dns.com", "dns.google", "dns.quad9.net"]);
export const outboundLog = [];

/** True when the run should use the real network (--live) rather than recorded data and the fake resolver. */
export const LIVE = process.argv.includes("--live");

// Outbound fetches from the Worker go through Node, so they honour HTTPS_PROXY
// (and NODE_EXTRA_CA_CERTS), which workerd itself does not.
const proxy = process.env.HTTPS_PROXY || process.env.https_proxy;
const ca = process.env.NODE_EXTRA_CA_CERTS ? readFileSync(process.env.NODE_EXTRA_CA_CERTS) : undefined;
const agent = proxy ? new ProxyAgent({ uri: proxy, requestTls: ca ? { ca } : undefined }) : undefined;

// ============================================================
// FAKE DNS-OVER-HTTPS RESOLVER
// ============================================================
//
// Answers RFC 8484 GET queries from a table of TXT records: { "name": ["text", ...] }.
// A name in the table gets its TXT records; anything else, and every other type
// (the DNSKEY and DS queries of the DNSSEC chain capture), gets an empty NOERROR
// answer. No answer carries signatures and no zone has keys, so every zone is
// unsigned: the Worker's DNSSEC check reports "unsigned" and the check rests on
// resolver agreement, as it does for a real unsigned zone.

function readName(msg, offset) {
  const labels = [];
  while (msg[offset] !== 0) {
    const len = msg[offset];
    labels.push(msg.subarray(offset + 1, offset + 1 + len).toString("latin1"));
    offset += len + 1;
  }
  return { name: labels.join(".").toLowerCase(), end: offset + 1 };
}

function txtRdata(text) {
  const bytes = Buffer.from(text, "utf8");
  const parts = [];
  for (let i = 0; i < bytes.length || i === 0; i += 255) {
    const chunk = bytes.subarray(i, i + 255);
    parts.push(Buffer.from([chunk.length]), chunk);
  }
  return Buffer.concat(parts);
}

export function fakeDohAnswer(query, txt) {
  const msg = Buffer.from(query);
  const { name, end } = readName(msg, 12);
  const qtype = msg.readUInt16BE(end);
  const records = qtype === 16 ? (txt[name] ?? []) : [];
  const header = Buffer.alloc(12);
  msg.copy(header, 0, 0, 2);                 // the query's id
  header.writeUInt16BE(0x8180, 2);           // QR, RD, RA; NOERROR
  header.writeUInt16BE(1, 4);                // QDCOUNT
  header.writeUInt16BE(records.length, 6);   // ANCOUNT
  const answers = records.map(text => {
    const rdata = txtRdata(text);
    const rr = Buffer.alloc(12);
    rr.writeUInt16BE(0xc00c, 0);             // the question's name
    rr.writeUInt16BE(16, 2);                 // TXT
    rr.writeUInt16BE(1, 4);                  // IN
    rr.writeUInt32BE(300, 6);                // TTL
    rr.writeUInt16BE(rdata.length, 10);
    return Buffer.concat([rr, rdata]);
  });
  return Buffer.concat([header, msg.subarray(12, end + 4), ...answers]);
}

/** The fake resolver's TXT table for CAs: { domain: ["openauthority-ca-sha512=<fp>"] } at _openauthority.<domain>. */
export function txtForCAs(cas) {
  const txt = {};
  for (const c of cas) {
    for (const d of c.domains) {
      const name = `_openauthority.${d.replace(/^\./, "").toLowerCase()}`;
      (txt[name] ??= []).push(`openauthority-ca-sha512=${c.fingerprint_sha512}`);
    }
  }
  return txt;
}

// ============================================================
// THE WORKER
// ============================================================

/**
 * Start the bundled Worker. `txt` is the fake resolver's table; without it (--live)
 * DNS-over-HTTPS goes to the real resolvers.
 */
export async function startWorker({ bindings, persistTo, port = 0, txt }) {
  const options = {
    modules: true,
    scriptPath: new URL("./.build/index.js", import.meta.url).pathname,
    compatibilityDate,
    d1Databases: { DB: "openauthority-db" },
    d1Persist: persistTo,
    host: "127.0.0.1",
    port,
    bindings,
    outboundService: async (req) => {
      const u = new URL(req.url);
      const host = u.hostname;
      const allowed = ALLOWED_OUTBOUND.has(host);
      outboundLog.push({ host, allowed, method: req.method, url: req.url.slice(0, 120) });
      if (!allowed) {
        return new Response(`outbound to ${host} blocked by test harness`, { status: 503 });
      }
      if (txt) {
        const q = u.searchParams.get("dns");
        if (req.method !== "GET" || !q) return new Response("fake resolver: GET ?dns= only", { status: 400 });
        const body = fakeDohAnswer(Buffer.from(q, "base64url"), txt);
        return new Response(body, { status: 200, headers: { "Content-Type": "application/dns-message" } });
      }
      const r = await ufetch(req.url, {
        method: req.method, headers: Object.fromEntries(req.headers), ...(agent ? { dispatcher: agent } : {}),
        body: ["GET", "HEAD"].includes(req.method) ? undefined : await req.arrayBuffer()
      });
      return new Response(await r.arrayBuffer(), { status: r.status, headers: r.headers });
    }
  };
  // Miniflare 5 changed its options format and ships a converter for the v4 one.
  const mf = new Miniflare(convertV4MiniflareOptions ? convertV4MiniflareOptions(options) : options);
  const url = await mf.ready;
  return { mf, url: url.toString().replace(/\/$/, "") };
}

/** Execute a SQL file statement by statement (D1 batch = one transaction). */
export async function execSqlFile(db, path) {
  const sql = readFileSync(path, "utf8")
    .split("\n").map(l => l.replace(/--.*$/, "")).join("\n");
  const stmts = sql.split(";").map(s => s.trim()).filter(Boolean);
  await db.batch(stmts.map(s => db.prepare(s)));
  return stmts.length;
}

/** Throwaway log keys: the P-256 key and the hybrid Ed25519 + ML-DSA-65 seeds, as production configures them. */
export async function signingKeys() {
  const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const b64 = (b) => Buffer.from(b).toString("base64");
  return {
    SIGNING_PRIVATE_KEY: b64(await crypto.subtle.exportKey("pkcs8", k.privateKey)),
    SIGNING_PUBLIC_KEY: b64(await crypto.subtle.exportKey("spki", k.publicKey)),
    LOG_ED25519_SEED: b64(randomBytes(32)),
    LOG_MLDSA65_SEED: b64(randomBytes(32))
  };
}

// ============================================================
// ASSERTIONS
// ============================================================

const results = [];

/** Record one expectation; `finish()` prints them and sets the exit code. */
export function expect(name, ok, detail) {
  results.push({ name, ok: Boolean(ok), detail });
}

export function finish() {
  for (const r of results) {
    console.log(`  [${r.ok ? "PASS" : "FAIL"}] ${r.name}${!r.ok && r.detail !== undefined ? ` — ${typeof r.detail === "string" ? r.detail : JSON.stringify(r.detail)}` : ""}`);
  }
  const failed = results.filter(r => !r.ok).length;
  console.log(`${results.length - failed}/${results.length} expectations met`);
  if (failed) process.exitCode = 1;
  return failed;
}
