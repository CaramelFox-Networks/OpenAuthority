import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

// Everything else here runs in Node, whose WebCrypto takes keys that the one in Cloudflare's runtime doesn't. This
// runs the DNSSEC vectors and the CA key policy's in that runtime itself, as wrangler brings it.
const require = createRequire(createRequire(import.meta.url).resolve("wrangler/package.json"));

const root = new URL("../../", import.meta.url);
const read = (path: string) => readFileSync(new URL(path, root), "utf8");
const vectors = JSON.parse(read("conformance/dnssec.json"));
const policy = JSON.parse(read("conformance/certificates.json")).key_policy;

const WORKER = `
  import "reflect-metadata";
  import { DnssecValidator, T_TXT } from "./src/dnssec";
  import { assertSelfSignedRoot } from "./src/certificate";
  import { caKeyPolicyProblem } from "./src/certificates/key-policy";
  import { X509Certificate } from "@peculiar/x509";
  const bytes = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
  const attempt = f => f().then(value => ({ value }), e => ({ error: e.message }));
  export default {
    async fetch(request) {
      const { vectors, certificates } = await request.json();
      const dnssec = [];
      for (const v of vectors) {
        const validator = new DnssecValidator(v.messages.map(bytes), v.at, v.anchors);
        dnssec.push(await attempt(async () => {
          const zone = await validator.validate(v.qname, T_TXT);
          return { zone, weakLinks: validator.weakLinks(zone) };
        }));
      }
      const policy = [];
      for (const pem of certificates) {
        policy.push(await attempt(async () => {
          const cert = new X509Certificate(pem);
          const problem = caKeyPolicyProblem(cert.rawData);
          if (problem === null) await assertSelfSignedRoot(cert);
          return problem;
        }));
      }
      return Response.json({ dnssec, policy });
    }
  };`;

let results: { dnssec: any[]; policy: any[] };
let runtime: { dispatchFetch: Function; dispose: () => Promise<void> };

beforeAll(async () => {
  const { Miniflare, convertV4MiniflareOptions } = require("miniflare");
  const { build } = require("esbuild");
  const bundle = await build({
    stdin: { contents: WORKER, resolveDir: root.pathname, loader: "js" },
    bundle: true, format: "esm", write: false, conditions: ["workerd", "worker", "browser"], logLevel: "silent"
  });
  runtime = new Miniflare(convertV4MiniflareOptions({
    modules: true, script: bundle.outputFiles[0].text,
    compatibilityDate: /^compatibility_date\s*=\s*"([^"]+)"/m.exec(read("wrangler.toml"))![1]
  }));
  const response = await runtime.dispatchFetch("http://test/", {
    method: "POST", body: JSON.stringify({ vectors, certificates: policy.map((c: any) => c.pem) })
  });
  results = await response.json();
}, 60_000);
afterAll(() => runtime?.dispose());

describe("in Cloudflare's runtime", () => {
  it("validates what the monitor validates", () => {
    expect(vectors.length).toBeGreaterThan(30);
    vectors.forEach((v: any, i: number) => {
      const passes = (v.monitor.status === "proven" || v.monitor.status === "weak") && !v.name.startsWith("algorithm 16");
      expect(results.dnssec[i], v.name).toEqual(passes
        ? { value: { zone: "ca.test", weakLinks: v.monitor.weak_links } } : { error: expect.any(String) });
    });
  });

  it("can verify the self-signature of every CA that the key policy accepts", () => {
    expect(policy.length).toBeGreaterThan(15);
    policy.forEach((c: any, i: number) => {
      expect(results.policy[i], c.name).toEqual({ value: c.problem });
    });
  });
});
