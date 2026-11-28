// Production upgrade: upgrade a copy of PRODUCTION to this code.
// Production's current schema + its real log, checkpoints and CAs -> apply
// migrations 0001-0004 -> run the new cron -> inspect.
import { writeFileSync, rmSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { startWorker, execSqlFile, signingKeys, outboundLog } from "./harness.mjs";

const here = new URL(".", import.meta.url).pathname;
const repo = new URL("..", import.meta.url).pathname;
const API = process.env.OA_API || "https://openauthority.dev/api";
const out = {};
const persist = here + ".state/upgrade";
mkdirSync(here + ".state", { recursive: true });

// A copy of production, from its public API
const getJSON = async (p) => (await fetch(API + p)).json();
const exportData = await getJSON("/audit/export?format=json");
const cas = [];
for (const id of [...new Set(exportData.logs.map(l => l.ca_id))]) cas.push(await getJSON(`/certificate/${id}`));
const cps = [];
for (let page = 1; ; page++) {
  const b = await getJSON(`/transparency/checkpoints?page=${page}&limit=100`);
  cps.push(...b.checkpoints);
  if (page >= b.pagination.totalPages) break;
}
cps.sort((a, b) => a.id - b.id);
const productionKey = (await getJSON("/transparency/public-key")).publicKey;
// The schema production ran before migrations/ existed
const { execSync } = await import("node:child_process");
writeFileSync(here + ".state/schema-before-migrations.sql",
  execSync("git show 7b6df9c:schema.sql", { cwd: repo }).toString());
rmSync(persist, { recursive: true, force: true });

const keys = await signingKeys();
const { mf, url } = await startWorker({
  persistTo: persist,
  port: 8788,
  // Production's PUBLIC key, so the self-check can verify the real checkpoint
  // signatures; the private key is a throwaway (new signatures won't match it).
  bindings: { ...keys, SIGNING_PUBLIC_KEY: productionKey, REKOR_URL: "https://rekor.invalid", TIMESTAMP_SERVICE_URL: "https://tsa.invalid" }
});
const db = await mf.getD1Database("DB");
const get = async (p) => { const r = await fetch(url + p); return { status: r.status, body: r.headers.get("content-type")?.includes("json") ? await r.json() : await r.text(), headers: r.headers }; };

// 1. Production's schema as it is today
out.productionSchemaStatements = await execSqlFile(db, here + ".state/schema-before-migrations.sql");

// 2. Production's data
for (const c of cas) {
  await db.prepare(`INSERT INTO certificate_authorities (id, fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number,
    not_before, not_after, pem_data, name_constraints_dns, name_constraints_ip, verified_at, last_check_at, status, consecutive_failures,
    created_at, successful_verification_count) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).bind(
    c.id, c.fingerprint_sha512, c.fingerprint_sha256, c.subject, c.issuer, c.serial_number, c.not_before, c.not_after, c.pem_data,
    JSON.stringify(c.name_constraints_dns), JSON.stringify(c.name_constraints_ip), c.verified_at, c.last_check_at, c.status,
    c.consecutive_failures, c.created_at, c.successful_verification_count).run();
}
const logs = exportData.logs.sort((a, b) => a.tree_position - b.tree_position);
for (let i = 0; i < logs.length; i += 20) {
  await db.batch(logs.slice(i, i + 20).map(l => db.prepare(`INSERT INTO verification_log
    (id, ca_id, check_type, target, success, details, checked_at, nonce, leaf_hash, tree_position) VALUES (?,?,?,?,?,?,?,?,?,?)`)
    .bind(l.id, l.ca_id, l.check_type, l.target, l.success ? 1 : 0, l.details, l.checked_at, l.nonce, l.leaf_hash, l.tree_position)));
}
for (let i = 0; i < cps.length; i += 10) {
  await db.batch(cps.slice(i, i + 10).map(c => db.prepare(`INSERT INTO transparency_checkpoints (id, tree_size, root_hash, timestamp,
    signature, previous_checkpoint_hash, checkpoint_hash, external_anchors, consistency_proof, rekor_entry_uuid, rekor_log_index, created_at)
    VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`).bind(c.id, c.tree_size, c.root_hash, c.timestamp, c.signature, c.previous_checkpoint_hash,
    c.checkpoint_hash, typeof c.external_anchors === "string" ? c.external_anchors : JSON.stringify(c.external_anchors),
    typeof c.consistency_proof === "string" || c.consistency_proof === null ? c.consistency_proof : JSON.stringify(c.consistency_proof),
    c.rekor_entry_uuid, c.rekor_log_index, c.created_at)));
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
out.loaded = { cas: cas.length, entries: logs.length, checkpoints: cps.length, merkleRows: rows.length };

// 3. The upgrade itself
out.migrations = {};
// OA_SKIP_MIGRATIONS=0002,0003 reproduces a deploy where those weren't applied.
const skip = (process.env.OA_SKIP_MIGRATIONS || "").split(",").filter(Boolean);
const migrations = ["0001_unique_tree_position.sql", "0002_trust_store_releases.sql", "0003_verification_evidence.sql", "0004_rate_limits.sql"]
  .filter(m => !skip.some(p => m.startsWith(p)));
out.skippedMigrations = skip;
for (const m of migrations) out.migrations[m] = await execSqlFile(db, repo + "migrations/" + m);
// ...and they are idempotent
for (const m of migrations) await execSqlFile(db, repo + "migrations/" + m);

// 4. Before the first cron run
const first = await get("/api/export?format=json");
out.beforeCron = {
  exportStatus: first.status,
  lazyRelease: first.body.release ? { checkpoint: first.body.release.manifest.checkpoint.id,
    certificates: first.body.release.manifest.certificates.map(c => c.subject.match(/CN=([^,]+)/)[1]) } : null,
  treeHead: (await get("/api/transparency/tree-head")).body
};

// 5. First cron run on the new code
const worker = await mf.getWorker();
await worker.scheduled({ cron: "*/30 * * * *", scheduledTime: new Date() });

const exp = await get("/api/export?format=json");
out.afterCron = {
  exportStatus: exp.status,
  releaseCheckpoint: exp.body.release?.manifest.checkpoint.id,
  releaseCertificates: exp.body.release?.manifest.certificates.map(c => c.subject.match(/CN=([^,]+)/)[1]),
  excluded: exp.body._meta?.excluded ?? [],
  evidenceEntries: exp.body.release?.evidence.map(d => d.entries.map(e => `${e.tree_position}:${e.check_type}`)),
  caStatus: (await db.prepare("SELECT id, status FROM certificate_authorities").all()).results,
  newLogEntries: (await db.prepare("SELECT tree_position, check_type, details FROM verification_log WHERE tree_position >= ?").bind(n).all()).results,
  checkpoints: (await db.prepare("SELECT COUNT(*) AS n, MAX(tree_size) AS size FROM transparency_checkpoints").first()),
  selfCheck: (await get("/api/audit/verify")).body,
  pemHeaders: Object.fromEntries([...(await fetch(url + "/api/export?format=pem")).headers].filter(([k]) => k.startsWith("x-"))),
  consistency: (await get(`/api/transparency/consistency?oldSize=256&newSize=${n}`)).body.proof?.proof.length,
  certificateDetails: (await get("/api/certificate/1")).body.eligibility_status
};
out.outbound = outboundLog;
writeFileSync(here + ".state/upgrade-result.json", JSON.stringify(out, null, 2));
console.log(`worker on ${url}; state in ${persist}`);
console.log(JSON.stringify({ ...out, afterCron: { ...out.afterCron, selfCheck: out.afterCron.selfCheck.summary } }, null, 2));
if (process.argv.includes("--serve")) {
  console.log(`SERVING ${url}  (monitor: python3 monitor/oa_monitor.py --api ${url}/api --full)`);
  await new Promise(() => {});
}
await mf.dispose();
