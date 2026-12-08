// Fresh install: create a database from schema.sql, upload CA certificates concurrently, run cron twice,
// check the evidence, and (with --monitor) run the monitor against the result.
//
//   node e2e/fresh-install.mjs                  two CAs made here with openssl, served by the fake resolver; no network
//   node e2e/fresh-install.mjs --live [a.pem]   the given CAs (default: the live trust store's) with real DNS
//   ... --monitor                               then run monitor/oa_monitor.py --no-rekor --no-dns --full against it
//   ... --serve                                 keep the Worker running afterwards
import { readFileSync, writeFileSync, rmSync, mkdirSync } from "node:fs";
import { createHash, X509Certificate } from "node:crypto";
import { execFileSync, spawnSync } from "node:child_process";
import { startWorker, execSqlFile, signingKeys, outboundLog, txtForCAs, expect, finish, LIVE } from "./harness.mjs";

const here = new URL(".", import.meta.url).pathname;
const repo = new URL("..", import.meta.url).pathname;
const state = here + ".state/";
const persist = state + "fresh";
rmSync(persist, { recursive: true, force: true });
mkdirSync(state + "certs", { recursive: true });

/** A self-signed ECDSA P-384 root limited to `domain`, with every IP address excluded (ip_scope "excluded"). */
function makeCA(domain) {
  const key = `${state}certs/${domain}.key`, pem = `${state}certs/${domain}.pem`;
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-sha384", "-nodes",
    "-keyout", key, "-out", pem, "-days", "3650", "-subj", `/O=OpenAuthority e2e/CN=${domain} Root CA`,
    "-addext", "basicConstraints=critical,CA:TRUE",
    "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    "-addext", `nameConstraints=critical,permitted;DNS:${domain},permitted;DNS:.${domain},excluded;IP:0.0.0.0/0.0.0.0,excluded;IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0`],
  { stdio: ["ignore", "ignore", "pipe"] });
  return readFileSync(pem, "utf8");
}

const fingerprint512 = pem => createHash("sha512").update(new X509Certificate(pem).raw).digest("hex");

let certs, txt;
if (LIVE) {
  const pems = process.argv.slice(2).filter(a => !a.startsWith("--"));
  if (pems.length) {
    certs = pems.map(p => ({ pem_data: readFileSync(p, "utf8") }));
  } else {
    // The live trust store's current CAs
    const list = await (await fetch("https://openauthority.dev/api/certificates?status=active")).json();
    certs = [];
    for (const c of list.certificates) {
      certs.push({ pem_data: (await (await fetch(`https://openauthority.dev/api/certificate/${c.id}`)).json()).pem_data });
    }
  }
} else {
  const domains = ["e2e-one.example", "e2e-two.example"];
  certs = domains.map(d => ({ pem_data: makeCA(d), domain: d }));
  txt = txtForCAs(certs.map(c => ({ fingerprint_sha512: fingerprint512(c.pem_data), domains: [c.domain] })));
}

const keys = await signingKeys();
const { mf, url } = await startWorker({
  persistTo: persist, port: 8789, txt,
  bindings: { ...keys, REKOR_URL: "https://rekor.invalid", TIMESTAMP_SERVICE_URL: "https://tsa.invalid" }
});
const db = await mf.getD1Database("DB");
const out = { schemaStatements: await execSqlFile(db, repo + "schema.sql") };
const get = async (p) => { const r = await fetch(url + p); return { status: r.status, text: await r.text() }; };

// Upload every certificate at the same time (atomic appends under real concurrency)
const upload = async (c, ip) => {
  const form = new FormData();
  form.append("certificate", new Blob([c.pem_data], { type: "application/x-pem-file" }), "ca.pem");
  const r = await fetch(url + "/api/upload", { method: "POST", body: form, headers: { "CF-Connecting-IP": ip } });
  return { status: r.status, body: await r.json() };
};
const results = await Promise.all(certs.map((c, i) => upload(c, `192.0.2.${i + 1}`)));
out.uploads = results.map(u => ({ status: u.status, message: u.body.message ?? u.body.error,
  dns: u.body.verifications?.dns }));
expect("Every upload is accepted (201)", results.every(u => u.status === 201), out.uploads);
out.duplicateUpload = (await upload(certs[0], "192.0.2.99")).status;
expect("Uploading a CA twice is refused (409)", out.duplicateUpload === 409, out.duplicateUpload);

const rows = (await db.prepare("SELECT tree_position, ca_id, check_type, target, success, details FROM verification_log ORDER BY tree_position").all()).results;
out.log = rows.map(r => `${r.tree_position} ca${r.ca_id} ${r.check_type} ${r.target} ${r.success ? "ok" : "FAIL"}`);
out.positionsContiguous = rows.every((r, i) => r.tree_position === i);
expect("Concurrent uploads leave the log contiguous", rows.length > 0 && out.positionsContiguous, out.log);

// Evidence: fetch through the API, check the hash, summarise the raw responses
out.evidence = [];
for (const r of rows.filter(r => r.check_type === "dns")) {
  const ref = /\[evidence sha256:([0-9a-f]{64})\]/.exec(r.details)?.[1];
  const res = ref ? await get(`/api/evidence/${ref}`) : { status: 0, text: "{}" };
  const doc = JSON.parse(res.text);
  out.evidence.push({
    target: r.target, hashMatches: Boolean(ref) && createHash("sha256").update(res.text).digest("hex") === ref,
    dnssec: doc.dnssec ? `${doc.dnssec.status}${doc.dnssec.detail ? `: ${doc.dnssec.detail}` : ""}` : "not recorded",
    responses: (doc.responses ?? []).map(x => `${x.resolver}:${x.ok ? `ok AD=${x.authenticated} RRSIG=${x.signatures}` : x.error.slice(0, 40)}`)
  });
}
expect("Every DNS check has evidence whose SHA-256 matches its log entry",
  out.evidence.length === certs.length && out.evidence.every(e => e.hashMatches), out.evidence);

// Cron: genesis checkpoint + first release (both CAs are probationary: empty release)
const worker = await mf.getWorker();
await worker.scheduled({ cron: "*/30 * * * *", scheduledTime: new Date() });
const th = JSON.parse((await get("/api/transparency/tree-head")).text);
const exp = JSON.parse((await get("/api/export?format=json")).text);
const pk = JSON.parse((await get("/api/public-key")).text);
out.afterCron1 = { treeHead: { checkpointId: th.checkpointId, treeSize: th.treeSize, signed: !!th.signature, hybrid: !!th.signatures },
  release: { id: exp.release?.id, format: exp.release?.manifest?.release_format, certificates: exp.release?.manifest?.certificateCount } };
expect("The first cron run signs a genesis checkpoint over the whole log", th.checkpointId && th.treeSize === rows.length,
  out.afterCron1.treeHead);
expect("The genesis checkpoint is the key transition: hybrid-signed and cross-signed with P-256",
  th.signature && th.signatures?.ed25519 && th.signatures?.["ml-dsa-65"], out.afterCron1.treeHead);
expect("The first release is format 5 and holds no CA yet (both are probationary)",
  out.afterCron1.release.format === 5 && out.afterCron1.release.certificates === 0, out.afterCron1.release);

writeFileSync(state + "fresh-epochs.json", JSON.stringify({
  log_public_key: keys.SIGNING_PUBLIC_KEY,
  log_keys: { ed25519: pk.logKeys?.ed25519?.publicKey, "ml-dsa-65": pk.logKeys?.["ml-dsa-65"]?.publicKey },
  key_transition: { checkpoint_id: Number(th.checkpointId), checkpoint_hash: th.checkpointHash },
  epochs: [{ epoch: 1, status: "current", genesis: { checkpoint_id: Number(th.checkpointId), checkpoint_hash: th.checkpointHash } }]
}, null, 2));

// A second run with nothing new must not create a checkpoint or release
await worker.scheduled({ cron: "*/30 * * * *", scheduledTime: new Date() });
out.afterCron2 = (await db.prepare("SELECT (SELECT COUNT(*) FROM transparency_checkpoints) AS checkpoints, (SELECT COUNT(*) FROM trust_store_releases) AS releases").first());
expect("A second cron run with nothing new adds no checkpoint or release",
  out.afterCron2.checkpoints === 1 && out.afterCron2.releases === 1, out.afterCron2);
const selfCheck = JSON.parse((await get("/api/audit/verify")).text);
out.selfCheck = selfCheck.summary;
expect("The self-check verifies the log and the tree", selfCheck.localIntegrity?.valid === true && selfCheck.merkleTree?.valid === true,
  { local: selfCheck.localIntegrity, tree: selfCheck.merkleTree });
out.outboundHosts = [...new Set(outboundLog.map(o => `${o.host}${o.allowed ? "" : " (blocked)"}`))];
const sent = outboundLog.filter(o => !o.allowed && o.method !== "GET" && !o.host.endsWith(".invalid"));
expect("Nothing was submitted outside the DNS resolvers", sent.length === 0, [...new Set(sent.map(o => o.host))]);

// The independent monitor, against this instance: every check it can make without Rekor or DNS
if (process.argv.includes("--monitor")) {
  const python = process.env.PYTHON || "python3";
  const m = spawnSync(python, [repo + "monitor/oa_monitor.py", "--api", `${url}/api`, "--epochs", state + "fresh-epochs.json",
    "--no-rekor", "--no-dns", "--full", "--report", state + "fresh-monitor.json"], { encoding: "utf8" });
  out.monitor = { exit: m.status, output: m.stdout.split("\n").filter(l => /\[(FAIL|WARN)\]|checks passed/.test(l)) };
  console.log(m.stdout);
  if (m.stderr) console.error(m.stderr);
  expect("The monitor passes against the fresh install", m.status === 0, out.monitor.output);
}

writeFileSync(state + "fresh-result.json", JSON.stringify(out, null, 2));
console.log(`worker on ${url}; details in e2e/.state/fresh-result.json`);
finish();
if (process.argv.includes("--serve")) {
  console.log(`SERVING ${url}  (monitor: python3 monitor/oa_monitor.py --api ${url}/api --epochs e2e/.state/fresh-epochs.json --no-rekor --full)`);
  await new Promise(() => {});
}
await mf.dispose();
