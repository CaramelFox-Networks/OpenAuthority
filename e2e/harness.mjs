// End-to-end harness (see e2e/README.md): runs the bundled Worker (the exact `wrangler deploy` output)
// in Miniflare with a local D1, real outbound DNS-over-HTTPS through the
// session proxy, and every other outbound request refused and recorded.
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
const require = createRequire(new URL("../package.json", import.meta.url));
const { Miniflare, convertV4MiniflareOptions } = require("miniflare");
const { ProxyAgent, fetch: ufetch } = require("undici");

// The compatibility date production deploys with
const compatibilityDate = readFileSync(new URL("../wrangler.toml", import.meta.url), "utf8")
  .match(/^compatibility_date\s*=\s*"([^"]+)"/m)[1];

export const ALLOWED_OUTBOUND = new Set(["cloudflare-dns.com", "dns.google", "dns.quad9.net"]);
export const outboundLog = [];

// Outbound fetches from the Worker go through Node, so they honour HTTPS_PROXY
// (and NODE_EXTRA_CA_CERTS), which workerd itself does not.
const proxy = process.env.HTTPS_PROXY || process.env.https_proxy;
const ca = process.env.NODE_EXTRA_CA_CERTS ? readFileSync(process.env.NODE_EXTRA_CA_CERTS) : undefined;
const agent = proxy ? new ProxyAgent({ uri: proxy, requestTls: ca ? { ca } : undefined }) : undefined;

export async function startWorker({ bindings, persistTo, port = 0 }) {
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
      const host = new URL(req.url).hostname;
      outboundLog.push({ host, allowed: ALLOWED_OUTBOUND.has(host), url: req.url.slice(0, 120) });
      if (!ALLOWED_OUTBOUND.has(host)) {
        return new Response(`outbound to ${host} blocked by test harness`, { status: 503 });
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

export async function signingKeys() {
  const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const b64 = (b) => Buffer.from(b).toString("base64");
  return {
    SIGNING_PRIVATE_KEY: b64(await crypto.subtle.exportKey("pkcs8", k.privateKey)),
    SIGNING_PUBLIC_KEY: b64(await crypto.subtle.exportKey("spki", k.publicKey))
  };
}
