import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, eligibleHistory, signingKeys, appendAt, HOUR } from "../helpers/log";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { storeEvidence, dnsEvidence } from "../../src/services/evidence";
import { handleGetCertificateDetails } from "../../src/routes/certificates";
import { handleGetInclusionProof, handleGetConsistencyProof } from "../../src/routes/transparency";
import worker from "../../src/index";
import { makeCA, V4_ALL, V6_ALL } from "../helpers/certs";

// Every route, through the Worker's own fetch handler.

let db: ReturnType<typeof createTestD1>;
let env: any;
let caId: number;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  const ca = await insertCA(db);
  caId = ca.id;
  await eligibleHistory(env, ca);
  await createCheckpoint(env);
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const call = (path: string, init?: RequestInit) => worker.fetch(new Request(`https://x${path}`, init), env);
const json = async (path: string, init?: RequestInit) => {
  const res = await call(path, init);
  return { status: res.status, headers: res.headers, body: await res.json() as any };
};

describe("worker entry point", () => {
  it("answers CORS preflight", async () => {
    const res = await call("/api/certificates", { method: "OPTIONS" });
    expect(res.status).toBe(200);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe("*");
    expect(await res.text()).toBe("");
  });

  it("reports health and limits", async () => {
    const r = await json("/health");
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ status: "ok", canonicalization: "RFC8785-JCS", limits: expect.any(Object) });
  });

  it("returns 404 for unknown paths and methods", async () => {
    expect((await call("/nope")).status).toBe(404);
    expect((await call("/api/certificates", { method: "DELETE" })).status).toBe(404);
  });

  it("runs the cron job from the scheduled handler", async () => {
    let job: Promise<unknown> | undefined;
    await worker.scheduled({} as any, env, { waitUntil: (p: Promise<unknown>) => { job = p; } } as any);
    await job;
    // The validator and checkpoint steps ran (one new checkpoint after the existing one)
    expect((db.raw.prepare("SELECT COUNT(*) AS n FROM transparency_checkpoints").get() as any).n).toBeGreaterThanOrEqual(1);
  });
});

describe("audit routes", () => {
  it("pages the log, optionally for one CA", async () => {
    const all = await json("/api/audit-log?page=1&limit=5");
    expect(all.body.logs).toHaveLength(5);
    expect(all.body.pagination.total).toBe(30);
    expect(typeof all.body.logs[0].success).toBe("boolean");

    expect((await json(`/api/audit?ca_id=${caId}`)).body.pagination.total).toBe(30);
    expect((await json("/api/audit?ca_id=999")).body.pagination.total).toBe(0);
    // A non-numeric ca_id is ignored rather than injected
    expect((await json("/api/audit?ca_id=1%20OR%201=1")).body.pagination.total).toBe(30);
  });

  it("lists one CA's log, rejecting bad ids", async () => {
    const r = await json(`/api/certificate/${caId}/audit`);
    expect(r.body).toMatchObject({ ca_id: caId, total: 30 });
    expect((await call("/api/certificate/abc/audit")).status).toBe(400);
  });

  it("exports the log as JSON with the tree root", async () => {
    const r = await json("/api/audit/export");
    expect(r.body.total).toBe(30);
    expect(r.body.merkle_tree.size).toBe(30);
    expect(r.body.merkle_tree.root).toMatch(/^[0-9a-f]{64}$/);
    expect(r.headers.get("Content-Disposition")).toMatch(/\.json/);
  });

  it("exports the log as CSV", async () => {
    const res = await call("/api/audit-export?format=csv");
    expect(res.headers.get("Content-Type")).toBe("text/csv");
    const lines = (await res.text()).split("\n");
    expect(lines[0]).toMatch(/^id,ca_id,subject/);
    expect(lines).toHaveLength(31);
  });

  it("runs the self-check", async () => {
    for (const p of ["/api/audit/verify", "/api/audit-verify"]) {
      const r = await json(p);
      expect(r.body.valid).toBe(true);
      expect(r.body.localIntegrity.entriesVerified).toBe(30);
    }
    expect((await json("/api/transparency/verify", { method: "POST" })).body.valid).toBe(true);
  });

  it("serves stored evidence by hash, byte for byte", async () => {
    const hash = await storeEvidence(env, caId, dnsEvidence({ success: true, domain: "example.com", resolverResults: [] }, "ab"));
    const res = await call(`/api/evidence/${hash}`);
    expect(res.status).toBe(200);
    const body = await res.text();
    const digest = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(body))).toString("hex");
    expect(digest).toBe(hash);
    expect(res.headers.get("Cache-Control")).toMatch(/immutable/);
    expect((await call(`/api/evidence/${"0".repeat(64)}`)).status).toBe(404);
  });
});

describe("certificate routes", () => {
  it("lists and searches certificates", async () => {
    const all = await json("/api/certificates");
    expect(all.body.certificates).toHaveLength(1);
    expect(all.body.certificates[0].name_constraints_dns).toEqual(["example.com"]);
    expect((await json("/api/certificates?search=example")).body.pagination.total).toBe(1);
    expect((await json("/api/certificates?search=nomatch")).body.pagination.total).toBe(0);
  });

  it("shows a certificate's details, history and eligibility", async () => {
    const r = await json(`/api/certificate/${caId}`);
    expect(r.status).toBe(200);
    expect(r.body.audit_log).toHaveLength(30);
    expect(r.body.total_successful_verifications).toBe(28);
    expect(r.body.total_failed_verifications).toBe(0);
    expect(r.body.eligibility_status.eligible_for_export).toBe(true);
    expect(r.body.inclusion_proof.leafIndex).toBe(0);
    expect(r.body.last_verified).toBeTruthy();
  });

  it("shows email (rfc822Name) constraints, read from the certificate", async () => {
    expect((await json(`/api/certificate/${caId}`)).body.name_constraints_email).toEqual([]);
    const pem = await makeCA([{ dns: "mail.example" }, { email: ".mail.example" }, { email: "mail.example" }],
                             [V4_ALL, V6_ALL], { serialNumber: "03" });
    db.raw.prepare("UPDATE certificate_authorities SET pem_data = ? WHERE id = ?").run(pem, caId);
    expect((await json(`/api/certificate/${caId}`)).body.name_constraints_email).toEqual([".mail.example", "mail.example"]);
    const listed = (await json("/api/certificates")).body.certificates[0];
    expect(listed.name_constraints_email).toEqual([".mail.example", "mail.example"]);
    expect(listed.pem_data).toBeUndefined();               // the list still doesn't carry certificates
    db.raw.prepare("UPDATE certificate_authorities SET pem_data = 'not a certificate' WHERE id = ?").run(caId);
    expect((await json(`/api/certificate/${caId}`)).body.name_constraints_email).toEqual([]);
  });

  describe("at-a-glance fields", () => {
    const detail = async (id = caId) => (await json(`/api/certificate/${id}`)).body;
    const listed = async (id = caId) => (await json("/api/certificates")).body.certificates.find((c: any) => c.id === id);
    const setPem = (pem: string, id = caId) =>
      db.raw.prepare("UPDATE certificate_authorities SET pem_data = ? WHERE id = ?").run(pem, id);
    const PERMITTED_V4 = { ip: [192, 0, 2, 0, 255, 255, 255, 0] };

    it("ip_scope: permitted ranges, everything excluded, or left open", async () => {
      // The test CA excludes 0.0.0.0/0 and ::/0
      expect((await detail()).ip_scope).toBe("excluded");
      expect((await listed()).ip_scope).toBe("excluded");
      const cases: Array<[any[], any[], string]> = [
        [[{ dns: "a.example" }, PERMITTED_V4], [V6_ALL], "permitted"],
        [[{ dns: "a.example" }], [V4_ALL], "unconstrained"],            // only IPv4 excluded
        [[{ dns: "a.example" }], [V6_ALL], "unconstrained"],            // only IPv6 excluded
        [[{ dns: "a.example" }], [], "unconstrained"],                  // no IP constraints at all
      ];
      for (const [permitted, excluded, scope] of cases) {
        setPem(await makeCA(permitted, excluded, { serialNumber: "04" }));
        expect([(await detail()).ip_scope, (await listed()).ip_scope]).toEqual([scope, scope]);
      }
    });

    it("key: type, size or curve, and signature algorithm", async () => {
      const ec = { type: "EC", curve: "P-384", signature_algorithm: "ecdsa-with-SHA384" };
      expect((await detail()).key).toEqual(ec);
      expect((await listed()).key).toEqual(ec);
      setPem(await makeCA([{ dns: "a.example" }], [V4_ALL, V6_ALL], { serialNumber: "05", rsaBits: 3072 }));
      const rsa = { type: "RSA", bits: 3072, signature_algorithm: "sha512WithRSAEncryption" };
      expect((await detail()).key).toEqual(rsa);
      expect((await listed()).key).toEqual(rsa);
    });

    it("safe defaults when the stored certificate doesn't parse", async () => {
      setPem("not a certificate");
      for (const c of [await detail(), await listed()]) {
        expect(c).toMatchObject({ ip_scope: "unconstrained", key: null, name_constraints_email: [] });
      }
    });

    it("last_success_at: the latest successful DNS or RDAP check, ignoring newer failures", async () => {
      const latestOk = (db.raw.prepare(`SELECT MAX(checked_at) AS t FROM verification_log
        WHERE ca_id = ? AND success = 1 AND check_type IN ('dns', 'whois')`).get(caId) as any).t;
      expect(latestOk).toBeTruthy();
      expect((await detail()).last_success_at).toBe(latestOk);
      await appendAt(env, { caId, checkType: "dns", target: "example.com", success: false, checkedAt: new Date(), details: "TXT record not found" });
      expect((await detail()).last_success_at).toBe(latestOk);
      expect((await listed()).last_success_at).toBe(latestOk);
      // An RDAP success counts too, and a status event doesn't
      const whois = new Date(Date.now() + HOUR);
      await appendAt(env, { caId, checkType: "whois", target: "192.0.2.0/24", checkedAt: whois, details: "Verified" });
      await appendAt(env, { caId, checkType: "certificate_promoted", target: "x", checkedAt: new Date(Date.now() + 2 * HOUR), details: "promoted" });
      expect((await listed()).last_success_at).toBe(whois.toISOString());

      // A CA that has never passed a check
      const fresh = await insertCA(db, { dns: "fresh.example", serial: "06", status: "probationary" });
      expect((await detail(fresh.id)).last_success_at).toBeNull();
      expect((await listed(fresh.id)).last_success_at).toBeNull();
    });

    it("the list carries consecutive_failures, and still no certificates", async () => {
      db.raw.prepare("UPDATE certificate_authorities SET consecutive_failures = 2 WHERE id = ?").run(caId);
      const c = await listed();
      expect(c.consecutive_failures).toBe(2);
      expect(c.pem_data).toBeUndefined();
      // existing fields are unchanged
      expect(c).toMatchObject({ name_constraints_dns: ["example.com"], name_constraints_ip: [], status: "active" });
    });
  });

  it("handles unknown and invalid ids", async () => {
    expect((await call("/api/certificate/999")).status).toBe(404);
    expect((await handleGetCertificateDetails(env, "abc", {})).status).toBe(400);
  });

  it("falls back to the oldest entry and creation time when there is no 'added' entry", async () => {
    const ca = await insertCA(db, { dns: "bare.example", serial: "02", status: "probationary" });
    const r = await json(`/api/certificate/${ca.id}`);
    expect(r.body.first_seen).toBeTruthy();
    expect(r.body.probation_started_at).toBe(r.body.first_seen);
    expect(r.body.last_verified).toBeNull();
    expect(r.body.inclusion_proof).toBeNull();
    expect(r.body.eligibility_status.eligible_for_export).toBe(false);
  });
});

describe("transparency routes", () => {
  it("serves the tree head", async () => {
    const r = await json("/api/transparency/tree-head");
    expect(r.body).toMatchObject({ treeSize: 30, currentTreeSize: 30, checkpointId: 1 });
  });

  it("serves inclusion proofs", async () => {
    const id = (db.raw.prepare("SELECT id FROM verification_log WHERE tree_position = 5").get() as any).id;
    const r = await json(`/api/transparency/proof/${id}`);
    expect(r.body.proof.leafIndex).toBe(5);
    expect((await call("/api/transparency/proof/99999")).status).toBe(404);
    expect((await handleGetInclusionProof(env, "x", {})).status).toBe(400);
  });

  it("rejects consistency proofs beyond the size limit", async () => {
    expect((await handleGetConsistencyProof(env, 1, Number.MAX_SAFE_INTEGER, {})).status).toBe(400);
  });

  it("lists checkpoints and shows one", async () => {
    const list = await json("/api/transparency/checkpoints");
    expect(list.body.checkpoints).toHaveLength(1);
    expect(Array.isArray(list.body.checkpoints[0].external_anchors)).toBe(true);
    const one = await json("/api/transparency/checkpoint/1");
    expect(one.body.tree_size).toBe(30);
    expect((await call("/api/transparency/checkpoint/2")).status).toBe(404);
    expect((await call("/api/transparency/checkpoint/abc")).status).toBe(400);
  });

  it("checks a Rekor entry on request", async () => {
    const post = (body: unknown) => json("/api/transparency/verify-rekor", { method: "POST", body: JSON.stringify(body) });
    expect((await post({})).status).toBe(400);
    const r = await post({ uuid: "abc", hash: "00" });
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ uuid: "abc", valid: false });
  });
});
