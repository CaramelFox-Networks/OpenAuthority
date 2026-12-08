import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import Ajv2020 from "ajv/dist/2020";
import addFormats from "ajv-formats";
import { createTestD1 } from "./helpers/d1";
import { insertCA, eligibleHistory, signingKeys, hybridSeeds, TestCA } from "./helpers/log";
import { makeCA, V4_ALL, V6_ALL } from "./helpers/certs";
import { createCheckpoint } from "../src/merkle/checkpoints";
import { publishLatestRelease } from "../src/trust/release";
import { dnsEvidence, evidenceStatement } from "../src/services/evidence";
import { V2_ROUTES, matchV2Route, SCHEMAS, API_VERSION_HEADER, handleV2 } from "../src/api-v2";
import worker from "../src/index";

// /api/v2: every path in schemas/openapi.json is routed, and real responses match the published JSON Schemas.

const dir = new URL("../schemas/", import.meta.url);
const files = readdirSync(dir).filter(f => f.endsWith(".schema.json"));
const openapi = JSON.parse(readFileSync(new URL("openapi.json", dir), "utf8"));

const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false, allowUnionTypes: true });
addFormats(ajv);
for (const f of files) ajv.addSchema(JSON.parse(readFileSync(new URL(f, dir), "utf8")));
const schemaId = (name: string) => `https://openauthority.dev/api/v2/schemas/${name}.schema.json`;

function check(name: string, data: unknown, at = "") {
  const validate = ajv.getSchema(schemaId(name) + at)!;
  expect(validate, name + at).toBeDefined();
  const ok = validate(data);
  expect(ok, `${name}${at}: ${ajv.errorsText(validate.errors)}`).toBe(true);
}

let db: ReturnType<typeof createTestD1>;
let env: any;
let a: TestCA;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

async function populate() {
  a = await insertCA(db, { dns: "a.example", serial: "01" });
  const b = await insertCA(db, { dns: "b.example", serial: "02" });
  await eligibleHistory(env, a);
  await createCheckpoint(env);
  await eligibleHistory(env, b);
  await createCheckpoint(env);
  await publishLatestRelease(env);
}

const v2 = (path: string, init?: RequestInit) => worker.fetch(new Request(`https://openauthority.dev/api/v2${path}`, init), env);
async function get(path: string, status = 200) {
  const res = await v2(path);
  expect(res.status, path).toBe(status);
  expect(res.headers.get(API_VERSION_HEADER)).toBe("2");
  return res.json() as Promise<any>;
}

describe("the published schemas", () => {
  it("are all served, compile, and are what the spec refers to", async () => {
    expect(files.map(f => f.replace(".schema.json", "")).sort()).toEqual(Object.keys(SCHEMAS).sort());
    for (const f of files) {
      const s = JSON.parse(readFileSync(new URL(f, dir), "utf8"));
      expect(s.$id).toBe(schemaId(f.replace(".schema.json", "")));
      const res = await v2(`/schemas/${f}`);
      expect(res.headers.get("Content-Type")).toBe("application/schema+json");
      expect(await res.json()).toEqual(s);
    }
    const refs = JSON.stringify(openapi).match(/"\$ref":"[^"]+"/g)!.map(r => r.slice(8, -1));
    expect(refs.length).toBeGreaterThan(10);
    for (const r of refs) {
      const [file, frag] = r.split("#");
      expect(file, r).toMatch(/^\.\/schemas\/[a-z-]+\.schema\.json$/);
      expect(files, r).toContain(file.slice("./schemas/".length));
      if (frag) expect(ajv.getSchema(schemaId(file.slice(10, -12)) + "#" + frag), r).toBeDefined();
    }
    expect(await get("/openapi.json")).toEqual(openapi);
  });

  it("answer unknown names, paths and methods with JSON errors", async () => {
    for (const [path, status, init] of [
      ["/schemas/nope.schema.json", 404], ["/schemas/__proto__.schema.json", 404], ["/nope", 404], ["", 404],
      ["/admin/anything", 404], ["/certificates", 405, { method: "POST" }]
    ] as const) {
      const res = await v2(path, init);
      expect(res.status, path).toBe(status);
      check("error", await res.json());
    }
    expect((await v2("/upload")).headers.get("Allow")).toBe("POST");
  });
});

describe("every documented path", () => {
  it("is routed to a handler", async () => {
    await populate();
    const sample = (t: string) => t.replace("{id}", String(a.id)).replace("{entryId}", "1").replace("{domain}", "a.example")
      .replace("{sha256}", "0".repeat(64)).replace("{name}", "error");
    for (const r of V2_ROUTES) {
      expect(matchV2Route(r.template === "/schemas/{name}.schema.json" ? "/schemas/x.schema.json" : sample(r.template))).toBe(r);
      for (const method of r.methods) {
        const init: RequestInit = method === "POST" ? { method, body: "{}", headers: { "Content-Type": "application/json" } } : {};
        const res = await v2(sample(r.template) + (r.template === "/transparency/consistency" ? "?oldSize=1&newSize=2" : ""), init);
        // Handled: anything but the router's own "not found" (evidence 0…0 legitimately doesn't exist)
        if (res.status === 404) expect((await res.json() as any).error, r.template).not.toBe("Not Found");
        expect(res.status, `${method} ${r.template}`).not.toBe(405);
      }
    }
  });
});

describe("responses match their schemas", () => {
  it("transparency", async () => {
    await populate();
    const pk = await get("/public-key");
    expect(pk.publicKey).toBe(env.SIGNING_PUBLIC_KEY);
    check("tree-head", await get("/transparency/tree-head"));
    const list = await get("/transparency/checkpoints");
    expect(list.checkpoints).toHaveLength(2);
    for (const cp of list.checkpoints) check("checkpoint", cp);
    // v2 parses the stored consistency proof on the single-checkpoint route too
    const one = await get(`/transparency/checkpoint/${list.checkpoints[0].id}`);
    check("checkpoint", one);
    expect(typeof one.consistency_proof).toBe("object");
    expect(one).toEqual(list.checkpoints[0]);
    const unversioned = await (await worker.fetch(new Request(`https://x/api/transparency/checkpoint/${one.id}`), env)).json() as any;
    expect(typeof unversioned.consistency_proof).toBe("string");
    const first = await get(`/transparency/checkpoint/${list.checkpoints[1].id}`);
    expect(first.consistency_proof).toBeNull();
    check("checkpoint", (await get(`/transparency/consistency?oldSize=1&newSize=${one.tree_size}`)).proof, "#/$defs/consistencyProof");
    check("error", await get("/transparency/checkpoint/999", 404));
    check("error", await get("/transparency/checkpoint/x", 400));
  });

  it("after the key transition: hybrid signatures and release format 5", async () => {
    a = await insertCA(db, { dns: "a.example", serial: "01" });
    await eligibleHistory(env, a);
    await createCheckpoint(env);
    Object.assign(env, hybridSeeds());
    const b = await insertCA(db, { dns: "b.example", serial: "02" });
    await eligibleHistory(env, b);
    await createCheckpoint(env);      // the transition: P-256 and hybrid
    await eligibleHistory(env, a);
    await createCheckpoint(env);      // hybrid only
    await publishLatestRelease(env);
    const pk = await get("/public-key");
    expect(pk.logKeys.algorithm).toBe("Ed25519+ML-DSA-65");
    expect(pk.keyTransition.checkpointId).toBe(2);
    const head = await get("/transparency/tree-head");
    check("tree-head", head);
    expect(head.signature).toBeUndefined();
    expect(Object.keys(head.signatures)).toEqual(["ed25519", "ml-dsa-65"]);
    const list = await get("/transparency/checkpoints");
    expect(list.checkpoints.map((c: any) => [Boolean(c.signature), Boolean(c.signatures)]))
      .toEqual([[false, true], [true, true], [true, false]]);
    for (const cp of list.checkpoints) check("checkpoint", cp);
    const exp = await get("/export?format=json");
    expect(exp.release.manifest.release_format).toBe(5);
    expect(exp.release.signatureAlgorithm).toBe("Ed25519+ML-DSA-65");
    check("release", exp.release);
  });

  it("the log and CAs", async () => {
    await populate();
    const logs = await get("/audit-log?limit=100");
    expect(logs.logs.length).toBeGreaterThan(50);
    for (const e of logs.logs) check("log-entry", e);
    for (const e of (await get("/audit/export")).logs) check("log-entry", e);
    for (const e of (await get(`/certificate/${a.id}/audit`)).logs) check("log-entry", e);
    const cas = await get("/certificates");
    for (const c of cas.certificates) check("certificate", c);
    const one = await get(`/certificate/${a.id}`);
    check("certificate", one);
    for (const e of one.audit_log) check("log-entry", e);
    check("error", await get("/certificate/999", 404));
  });

  it("releases", async () => {
    await populate();
    const exp = await get("/export?format=json");
    expect(exp.release.manifest.certificateCount).toBe(2);
    check("release", exp.release);
    const summary = await get("/release/summary");
    check("release-summary", summary);
    expect(summary.release).toMatchObject({ id: exp.release.id, contentHash: exp.release.manifest.contentHash });
    const snap = await get("/transparency/snapshot");
    check("release", { manifest: snap.manifest, signature: snap.signature, signatureAlgorithm: snap.signatureAlgorithm,
                       manifestSha256: snap.manifestSha256, evidence: snap.evidence });
    check("error", await get("/export?format=nope", 400));
  });

  it("evidence", async () => {
    a = await insertCA(db, { dns: "a.example" });
    const doc = dnsEvidence({ success: true, domain: "a.example", resolverResults: [
      { resolver: "cloudflare", query: "_openauthority.a.example", url: "https://x", success: true, response: "AAEC" } as any
    ] }, "ab".repeat(64));
    const { hash, statement } = await evidenceStatement(env, a.id, doc);
    await statement.run();
    expect(hash).toMatch(/^[0-9a-f]{64}$/);
    check("evidence", await get(`/evidence/${hash}`));
  });

  it("pre-check reports", async () => {
    const form = new FormData();
    form.append("certificate", new File([await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { rsaBits: 3072 })], "ca.pem"));
    const res = await v2("/precheck", { method: "POST", body: form, headers: { "CF-Connecting-IP": "192.0.2.1" } });
    const body = await res.json() as any;
    expect(body.checks.length).toBeGreaterThan(2);
    check("precheck", body);
    const bad = new FormData();
    bad.append("certificate", new File(["not a certificate"], "ca.pem"));
    check("precheck", await (await v2("/precheck", { method: "POST", body: bad })).json());
  });

  it("health, feeds, and plain-text errors become JSON", async () => {
    expect((await get("/health")).status).toBeDefined();
    const feed = await v2("/feeds/trust-store.json");
    expect(feed.headers.get("Content-Type")).toBe("application/feed+json; charset=utf-8");
    expect(feed.headers.get(API_VERSION_HEADER)).toBe("2");
    // A route the handlers answer with a plain-text 404 (e.g. a CA id that isn't a number) becomes JSON
    const res = await v2("/certificate/x");
    expect(res.status).toBe(404);
    expect(res.headers.get("Content-Type")).toBe("application/json");
    check("error", await res.json());
  });
});

describe("the v2 router", () => {
  it("turns any non-JSON error into a JSON one", async () => {
    for (const [body, type, want] of [["", undefined, "HTTP 429"], ["Slow down", "text/plain", "Slow down"]] as const) {
      const res = await handleV2(new Request("https://x/api/v2/health"), {}, async () =>
        new Response(body, { status: 429, headers: type ? { "Content-Type": type } : {} }));
      expect(res.headers.get("Content-Type")).toBe("application/json");
      expect(await res.json()).toEqual({ error: want });
    }
  });
});
