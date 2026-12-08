// Production upgrade: upgrade a copy of PRODUCTION to this code.
// Production's data (log, checkpoints, CAs) in the schema production started from -> apply every
// migration -> run the new code's first export and first cron -> check the result.
//
//   node e2e/production-upgrade.mjs            from the recorded copy (e2e/fixtures/production.json.gz), no network
//   node e2e/production-upgrade.mjs --live     from the live API, with real DNS
//   node e2e/production-upgrade.mjs --record   save the live API's data as the recorded copy, then run from it
//   ... --serve                                keep the Worker running for the monitor afterwards
import { writeFileSync, readFileSync, rmSync, mkdirSync, readdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { gzipSync, gunzipSync } from "node:zlib";
import { startWorker, execSqlFile, signingKeys, outboundLog, txtForCAs, expect, finish, LIVE } from "./harness.mjs";

const here = new URL(".", import.meta.url).pathname;
const repo = new URL("..", import.meta.url).pathname;
const API = process.env.OA_API || "https://openauthority.dev/api";
const FIXTURE = here + "fixtures/production.json.gz";
const out = {};
const persist = here + ".state/upgrade";
mkdirSync(here + ".state", { recursive: true });

// ============================================================
// 1. A copy of production
// ============================================================

async function fromApi() {
  const getJSON = async (p) => {
    const r = await fetch(API + p);
    if (!r.ok) throw new Error(`${API}${p}: HTTP ${r.status}`);
    return r.json();
  };
  const auditExport = await getJSON("/audit/export?format=json");
  const cas = [];
  for (const id of [...new Set(auditExport.logs.map(l => l.ca_id))].sort((a, b) => a - b)) {
    cas.push(await getJSON(`/certificate/${id}`));
  }
  const checkpoints = [];
  for (let page = 1; ; page++) {
    const b = await getJSON(`/transparency/checkpoints?page=${page}&limit=100`);
    checkpoints.push(...b.checkpoints);
    if (page >= b.pagination.totalPages) break;
  }
  checkpoints.sort((a, b) => a.id - b.id);
  const publicKey = (await getJSON("/transparency/public-key")).publicKey;
  // Only what this script reads, so the recorded copy stays small
  const keep = ["id", "fingerprint_sha512", "fingerprint_sha256", "subject", "issuer", "serial_number", "not_before",
    "not_after", "pem_data", "name_constraints_dns", "name_constraints_ip", "verified_at", "last_check_at", "status",
    "consecutive_failures", "created_at", "successful_verification_count", "superseded_by"];
  return {
    recordedAt: new Date().toISOString(),
    api: API,
    publicKey,
    cas: cas.map(c => Object.fromEntries(keep.map(k => [k, c[k] ?? null]))),
    logs: auditExport.logs.map(l => ({ id: l.id, ca_id: l.ca_id, check_type: l.check_type, target: l.target,
      success: l.success, details: l.details, checked_at: l.checked_at, nonce: l.nonce, leaf_hash: l.leaf_hash,
      tree_position: l.tree_position })),
    // The anchors' proofs (Rekor entries, RFC 3161 tokens) are most of the data and nothing here checks
    // them, so the recorded copy keeps only each anchor's type, time and service.
    checkpoints: checkpoints.map(c => ({ ...c, external_anchors: (typeof c.external_anchors === "string"
      ? JSON.parse(c.external_anchors) : c.external_anchors ?? []).map(a => ({ type: a.type, timestamp: a.timestamp, serviceUrl: a.serviceUrl, trimmed: true })) }))
  };
}

let prod;
if (LIVE || process.argv.includes("--record")) {
  prod = await fromApi();
  if (process.argv.includes("--record")) {
    mkdirSync(here + "fixtures", { recursive: true });
    writeFileSync(FIXTURE, gzipSync(JSON.stringify(prod), { level: 9 }));
    console.log(`recorded ${prod.logs.length} entries, ${prod.checkpoints.length} checkpoints, ${prod.cas.length} CAs to ${FIXTURE}`);
  }
} else {
  prod = JSON.parse(gunzipSync(readFileSync(FIXTURE)).toString("utf8"));
}
out.source = { recordedAt: LIVE ? "live" : prod.recordedAt, api: prod.api };

rmSync(persist, { recursive: true, force: true });

// The fake resolver publishes every CA's record, so the first cron's checks pass as they do in production
const domains = c => (typeof c.name_constraints_dns === "string" ? JSON.parse(c.name_constraints_dns) : c.name_constraints_dns) ?? [];
const txt = LIVE ? undefined : txtForCAs(prod.cas.map(c => ({ fingerprint_sha512: c.fingerprint_sha512, domains: domains(c) })));

const keys = await signingKeys();
const { mf, url } = await startWorker({
  persistTo: persist,
  port: 8788,
  txt,
  // Production's PUBLIC P-256 key, so the self-check can verify the real checkpoint
  // signatures; the private keys are throwaways (new signatures won't match production's).
  bindings: { ...keys, SIGNING_PUBLIC_KEY: prod.publicKey, REKOR_URL: "https://rekor.invalid", TIMESTAMP_SERVICE_URL: "https://tsa.invalid" }
});
const db = await mf.getD1Database("DB");
const get = async (p) => { const r = await fetch(url + p); return { status: r.status, body: r.headers.get("content-type")?.includes("json") ? await r.json() : await r.text(), headers: r.headers }; };

// ============================================================
// 2. Production's schema and data
// ============================================================

// The schema production ran before migrations/ existed (schema.sql at 7b6df9c)
out.productionSchemaStatements = await execSqlFile(db, here + "fixtures/schema-before-migrations.sql");
// ...and the columns the Worker has since added to it at runtime (RUNTIME_COLUMNS in src/db/schema.ts)
for (const sql of [
  "ALTER TABLE certificate_authorities ADD COLUMN superseded_by INTEGER REFERENCES certificate_authorities(id)",
  "ALTER TABLE transparency_checkpoints ADD COLUMN note TEXT",
  "ALTER TABLE transparency_checkpoints ADD COLUMN signatures TEXT"
]) await db.prepare(sql).run();

for (const c of prod.cas) {
  // The API shows a re-enrolled CA as "superseded"; the row keeps the status it had (here: active)
  const status = c.status === "superseded" ? "active" : c.status;
  await db.prepare(`INSERT INTO certificate_authorities (id, fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number,
    not_before, not_after, pem_data, name_constraints_dns, name_constraints_ip, verified_at, last_check_at, status, consecutive_failures,
    created_at, successful_verification_count) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(
    c.id, c.fingerprint_sha512, c.fingerprint_sha256, c.subject, c.issuer, c.serial_number, c.not_before, c.not_after, c.pem_data,
    JSON.stringify(c.name_constraints_dns), JSON.stringify(c.name_constraints_ip), c.verified_at, c.last_check_at, status,
    c.consecutive_failures, c.created_at, c.successful_verification_count).run();
}
// (after every row exists: superseded_by references a later CA)
for (const c of prod.cas.filter(c => c.superseded_by)) {
  await db.prepare("UPDATE certificate_authorities SET superseded_by = ? WHERE id = ?").bind(c.superseded_by, c.id).run();
}
const logs = [...prod.logs].sort((a, b) => a.tree_position - b.tree_position);
for (let i = 0; i < logs.length; i += 20) {
  await db.batch(logs.slice(i, i + 20).map(l => db.prepare(`INSERT INTO verification_log
    (id, ca_id, check_type, target, success, details, checked_at, nonce, leaf_hash, tree_position) VALUES (?,?,?,?,?,?,?,?,?,?)`)
    .bind(l.id, l.ca_id, l.check_type, l.target, l.success ? 1 : 0, l.details, l.checked_at, l.nonce, l.leaf_hash, l.tree_position)));
}
const json = v => (typeof v === "string" || v === null || v === undefined ? v ?? null : JSON.stringify(v));
const cps = prod.checkpoints;
for (let i = 0; i < cps.length; i += 10) {
  await db.batch(cps.slice(i, i + 10).map(c => db.prepare(`INSERT INTO transparency_checkpoints (id, tree_size, root_hash, timestamp,
    signature, previous_checkpoint_hash, checkpoint_hash, external_anchors, consistency_proof, rekor_entry_uuid, rekor_log_index, created_at,
    note, signatures) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(c.id, c.tree_size, c.root_hash, c.timestamp, c.signature ?? null,
    c.previous_checkpoint_hash, c.checkpoint_hash, json(c.external_anchors), json(c.consistency_proof),
    c.rekor_entry_uuid, c.rekor_log_index, c.created_at, c.note ?? null, json(c.signatures))));
}
// merkle_nodes the way production has them: every complete subtree, plus the
// incomplete right-edge rows the old code also wrote.
const sha = (b) => createHash("sha256").update(b).digest();
const nodeHash = (l, r) => sha(Buffer.concat([Buffer.from([1]), l, r]));
const leaves = logs.map(l => Buffer.from(l.leaf_hash, "hex"));
const n = leaves.length;
const mth = (s, size) => { if (size === 1) return leaves[s]; let k = 1; while (k * 2 < size) k *= 2; return nodeHash(mth(s, k), mth(s + k, size - k)); };
const rows = [];
for (let level = 0; 2 ** level <= n; level++) {
  const w = 2 ** level;
  for (let idx = 0; idx * w < n; idx++) {
    const size = Math.min(w, n - idx * w);
    rows.push([level, idx, mth(idx * w, size).toString("hex")]); // partial rows hold MTH of the partial range, like the old code
  }
}
for (let i = 0; i < rows.length; i += 30) {
  await db.batch(rows.slice(i, i + 30).map(([l, x, h]) => db.prepare("INSERT INTO merkle_nodes (level, idx, hash, updated_at) VALUES (?,?,?,'prod')").bind(l, x, h)));
}
// The upgrade happens some time after the recording: every current CA is due for a check, so the
// first cron run always checks, logs and checkpoints, however old the recorded copy is.
await db.prepare(`UPDATE certificate_authorities SET last_check_at = '2000-01-01T00:00:00.000Z'
  WHERE status IN ('active', 'probationary') AND superseded_by IS NULL`).run();
out.loaded = { cas: prod.cas.length, entries: logs.length, checkpoints: cps.length, merkleRows: rows.length };
const lastCp = cps[cps.length - 1];
expect("The copy of production has a log and checkpoints", n > 0 && cps.length > 0, out.loaded);
expect("The copy's latest checkpoint covers its whole log", lastCp && Number(lastCp.tree_size) === n,
  `checkpoint ${lastCp?.id} covers ${lastCp?.tree_size} of ${n} entries`);

// ============================================================
// 3. The upgrade itself
// ============================================================

out.migrations = {};
// OA_SKIP_MIGRATIONS=0002,0003 reproduces a deploy where those weren't applied.
const skip = (process.env.OA_SKIP_MIGRATIONS || "").split(",").filter(Boolean);
const migrations = readdirSync(repo + "migrations").filter(f => f.endsWith(".sql")).sort()
  .filter(m => !skip.some(p => m.startsWith(p)));
out.skippedMigrations = skip;
let migrationError = null;
try {
  for (const m of migrations) out.migrations[m] = await execSqlFile(db, repo + "migrations/" + m);
  // ...and they are idempotent
  for (const m of migrations) await execSqlFile(db, repo + "migrations/" + m);
} catch (e) {
  migrationError = String(e);
}
expect("Every migration applies to production's data, twice", migrationError === null, migrationError);

// ============================================================
// 4. Before the first cron run
// ============================================================

const first = await get("/api/export?format=json");
out.beforeCron = {
  exportStatus: first.status,
  release: first.body.release ? { checkpoint: first.body.release.manifest.checkpoint.id,
    certificates: first.body.release.manifest.certificates.map(c => c.subject.match(/CN=([^,]+)/)?.[1] ?? c.subject) } : null,
  treeHead: (await get("/api/transparency/tree-head")).body
};
expect("The first export (before any cron run) answers 200 with a release", first.status === 200 && out.beforeCron.release,
  `HTTP ${first.status}`);
expect("The tree head is production's latest checkpoint", out.beforeCron.treeHead?.treeSize === n
  && out.beforeCron.treeHead?.rootHash === lastCp.root_hash, out.beforeCron.treeHead);

// ============================================================
// 5. First cron run on the new code
// ============================================================

const worker = await mf.getWorker();
await worker.scheduled({ cron: "*/30 * * * *", scheduledTime: new Date() });

const exp = await get("/api/export?format=json");
const newEntries = (await db.prepare("SELECT tree_position, check_type, target, success, details FROM verification_log WHERE tree_position >= ? ORDER BY tree_position").bind(n).all()).results;
const health = (await get("/api/health")).body;
const selfCheck = (await get("/api/audit/verify")).body;
const consistency = await get(`/api/transparency/consistency?oldSize=${Math.max(1, Math.floor(n / 2))}&newSize=${n}`);
out.afterCron = {
  exportStatus: exp.status,
  releaseCheckpoint: exp.body.release?.manifest.checkpoint.id,
  releaseCertificates: exp.body.release?.manifest.certificates.map(c => c.subject.match(/CN=([^,]+)/)?.[1] ?? c.subject),
  excluded: exp.body._meta?.excluded ?? [],
  caStatus: (await db.prepare("SELECT id, status, consecutive_failures FROM certificate_authorities").all()).results,
  newLogEntries: newEntries.map(e => `${e.tree_position} ${e.check_type} ${e.target} ${e.success ? "ok" : "FAIL"}`),
  checkpoints: (await db.prepare("SELECT COUNT(*) AS n, MAX(tree_size) AS size FROM transparency_checkpoints").first()),
  cron: health.cron,
  selfCheck: selfCheck.summary,
  pemHeaders: Object.fromEntries([...(await fetch(url + "/api/export?format=pem")).headers].filter(([k]) => k.startsWith("x-"))),
  consistencyProofLength: consistency.body.proof?.proof?.length
};

// Cron steps that need the outside world (anchors, the tlog mirror and backups, which have no bucket here) may fail
const OFFLINE_STEPS = new Set(["retry anchors", "tlog mirror", "backup"]);
const failedSteps = (Array.isArray(health.cron) ? health.cron : []).filter(s => s.consecutiveFailures > 0 && !OFFLINE_STEPS.has(s.step));
expect("Every cron step succeeds on production's data", Array.isArray(health.cron) && failedSteps.length === 0,
  failedSteps.map(s => s.step));
expect("The cron run appends to the log, contiguously", newEntries.length > 0 && newEntries.every((e, i) => e.tree_position === n + i),
  out.afterCron.newLogEntries);
expect("Every check the cron run made passed", newEntries.filter(e => ["dns", "rdap"].includes(e.check_type)).every(e => e.success),
  out.afterCron.newLogEntries.filter(e => e.endsWith("FAIL")));
expect("No CA was revoked by the upgrade", out.afterCron.caStatus.every(c => c.status !== "revoked"
  || prod.cas.find(p => p.id === c.id)?.status === "revoked"), out.afterCron.caStatus);
expect("A new checkpoint covers the new entries", out.afterCron.checkpoints.n === cps.length + 1
  && out.afterCron.checkpoints.size === n + newEntries.length, out.afterCron.checkpoints);
expect("The export after cron is a release for the new checkpoint", exp.status === 200
  && exp.body.release?.manifest.checkpoint.id > Number(lastCp.id), { status: exp.status, checkpoint: out.afterCron.releaseCheckpoint });
expect("A consistency proof is served for production's history", consistency.status === 200 && out.afterCron.consistencyProofLength > 0,
  `HTTP ${consistency.status}`);
expect("The self-check verifies every log entry and the tree against the latest checkpoint", selfCheck.valid === true
  && selfCheck.localIntegrity?.entriesVerified === n + newEntries.length && selfCheck.merkleTree?.valid === true,
  { summary: selfCheck.summary, local: selfCheck.localIntegrity, tree: selfCheck.merkleTree });
// Anchoring goes to the .invalid services configured above (and is refused); the self-check reads
// Rekor entries (GET, refused). Nothing may be submitted to a real service.
const sent = outboundLog.filter(o => !o.allowed && o.method !== "GET" && !o.host.endsWith(".invalid"));
expect("Nothing was submitted outside the DNS resolvers (no Rekor entry, no timestamp request)", sent.length === 0,
  [...new Set(sent.map(o => o.host))]);

out.outbound = outboundLog;
writeFileSync(here + ".state/upgrade-result.json", JSON.stringify(out, null, 2));
console.log(`worker on ${url}; state in ${persist}; details in e2e/.state/upgrade-result.json`);
finish();
if (process.argv.includes("--serve")) {
  console.log(`SERVING ${url}  (monitor: python3 monitor/oa_monitor.py --api ${url}/api --full)`);
  await new Promise(() => {});
}
await mf.dispose();
