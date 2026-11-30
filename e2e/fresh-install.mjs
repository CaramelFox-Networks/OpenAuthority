// Fresh install: Upload the two real CA certificates (live DNS,
// concurrently), run cron twice, inspect evidence, then serve for the monitor.
import { readFileSync, writeFileSync, rmSync, mkdirSync } from "node:fs";
import { createHash } from "node:crypto";
import { startWorker, execSqlFile, signingKeys, outboundLog } from "./harness.mjs";

const here = new URL(".", import.meta.url).pathname;
const repo = new URL("..", import.meta.url).pathname;
// PEM files to upload: e2e/fresh-install.mjs a.pem b.pem  (default: the live trust store's CAs)
const pems = process.argv.slice(2).filter(a => !a.startsWith("--"));
const live = async (id) => (await (await fetch(`https://openauthority.dev/api/certificate/${id}`)).json()).pem_data;
const certs = pems.length ? pems.map(p => ({ pem_data: readFileSync(p, "utf8") })) : [{ pem_data: await live(1) }, { pem_data: await live(2) }];
const persist = here + ".state/fresh";
rmSync(persist, { recursive: true, force: true });
mkdirSync(here + ".state", { recursive: true });
const keys = await signingKeys();
const { mf, url } = await startWorker({
  persistTo: persist, port: 8789,
  bindings: { ...keys, REKOR_URL: "https://rekor.invalid", TIMESTAMP_SERVICE_URL: "https://tsa.invalid" }
});
const db = await mf.getD1Database("DB");
const out = { schemaStatements: await execSqlFile(db, repo + "schema.sql") };
const get = async (p) => { const r = await fetch(url + p); return { status: r.status, text: await r.text() }; };

// Upload both certificates at the same time (atomic appends under real concurrency)
const upload = async (c, ip) => {
  const form = new FormData();
  form.append("certificate", new Blob([c.pem_data], { type: "application/x-pem-file" }), "ca.pem");
  const r = await fetch(url + "/api/upload", { method: "POST", body: form, headers: { "CF-Connecting-IP": ip } });
  return { status: r.status, body: await r.json() };
};
const results = await Promise.all(certs.map((c, i) => upload(c, `192.0.2.${i + 1}`)));
out.uploads = results.map(u => ({ status: u.status, message: u.body.message ?? u.body.error,
  dns: u.body.verifications?.dns }));
out.duplicateUpload = (await upload(certs[0], "192.0.2.99")).status;

const rows = (await db.prepare("SELECT tree_position, ca_id, check_type, target, success, details FROM verification_log ORDER BY tree_position").all()).results;
out.log = rows.map(r => `${r.tree_position} ca${r.ca_id} ${r.check_type} ${r.target} ${r.success ? "ok" : "FAIL"}`);
out.positionsContiguous = rows.every((r, i) => r.tree_position === i);

// Evidence: fetch through the API, check the hash, summarise the raw responses
out.evidence = [];
for (const r of rows.filter(r => r.check_type === "dns")) {
  const ref = /\[evidence sha256:([0-9a-f]{64})\]/.exec(r.details)[1];
  const res = await get(`/api/evidence/${ref}`);
  const doc = JSON.parse(res.text);
  out.evidence.push({
    target: r.target, hashMatches: createHash("sha256").update(res.text).digest("hex") === ref,
    dnssec: doc.dnssec ? `${doc.dnssec.status}${doc.dnssec.detail ? `: ${doc.dnssec.detail}` : ""}` : "not recorded",
    responses: doc.responses.map(x => `${x.resolver}:${x.ok ? `ok AD=${x.authenticated} RRSIG=${x.signatures}` : x.error.slice(0, 40)}`)
  });
}

// Cron: genesis checkpoint + first release (both CAs are probationary: empty release)
const worker = await mf.getWorker();
await worker.scheduled({ cron: "*/30 * * * *", scheduledTime: new Date() });
const th = JSON.parse((await get("/api/transparency/tree-head")).text);
const exp = JSON.parse((await get("/api/export?format=json")).text);
out.afterCron1 = { treeHead: { checkpointId: th.checkpointId, treeSize: th.treeSize, signed: !!th.signature },
  release: { id: exp.release.id, certificates: exp.release.manifest.certificateCount } };
writeFileSync(here + ".state/fresh-epochs.json", JSON.stringify({ log_public_key: keys.SIGNING_PUBLIC_KEY,
  epochs: [{ epoch: 1, status: "current", genesis: { checkpoint_id: th.checkpointId, checkpoint_hash: th.checkpointHash } }] }));
// A second run with nothing new must not create a checkpoint or release
await worker.scheduled({ cron: "*/30 * * * *", scheduledTime: new Date() });
out.afterCron2 = (await db.prepare("SELECT (SELECT COUNT(*) FROM transparency_checkpoints) AS checkpoints, (SELECT COUNT(*) FROM trust_store_releases) AS releases").first());
out.selfCheck = JSON.parse((await get("/api/audit/verify")).text).summary;
out.outboundHosts = [...new Set(outboundLog.map(o => `${o.host}${o.allowed ? "" : " (blocked)"}`))];
writeFileSync(here + ".state/fresh-result.json", JSON.stringify(out, null, 2));
console.log(JSON.stringify(out, null, 2));
if (process.argv.includes("--serve")) {
  console.log(`SERVING ${url}  (monitor: python3 monitor/oa_monitor.py --api ${url}/api --epochs e2e/.state/fresh-epochs.json --no-rekor --full)`);
  await new Promise(() => {});
}
await mf.dispose();
