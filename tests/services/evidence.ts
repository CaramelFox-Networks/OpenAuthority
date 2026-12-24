import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA } from "../helpers/log";
import { dnsEvidence, storeEvidence, withEvidence, EVIDENCE_REF, rdapEvidence } from "../../src/services/evidence";
import { handleAuditRoutes } from "../../src/routes/audit";
import { runValidator } from "../../src/jobs/validator";

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(() => {
  db = createTestD1();
  env = { DB: db };
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const sha256 = async (t: string) => Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(t))).toString("hex");

describe("verification evidence", () => {
  it("is stored by hash and served byte-for-byte", async () => {
    const ca = await insertCA(db);
    const doc = dnsEvidence({
      success: true, domain: "example.com", normalizedDomain: "example.com",
      resolverResults: [{ resolver: "A", success: true, query: "_openauthority.example.com", url: "u", response: "AAAA", authenticated: false, signatures: 0 },
                        { resolver: "B", success: false, query: "_openauthority.example.com", error: "HTTP 500" }]
    }, "AB".repeat(64));
    const hash = await storeEvidence(env, ca.id, doc);
    expect(await storeEvidence(env, ca.id, doc)).toBe(hash); // idempotent

    const res = await handleAuditRoutes(new Request(`https://x/api/evidence/${hash}`), env, {});
    const body = await res!.text();
    expect(await sha256(body)).toBe(hash);
    expect(JSON.parse(body)).toMatchObject({ type: "openauthority-dns-evidence", expected_record: `openauthority-ca-sha512=${"ab".repeat(64)}` });
    expect((await handleAuditRoutes(new Request(`https://x/api/evidence/${"0".repeat(64)}`), env, {}))!.status).toBe(404);
  });

  it("is referenced from the log entry", () => {
    const d = withEvidence("Verified", "f".repeat(64));
    expect(EVIDENCE_REF.exec(d)![1]).toBe("f".repeat(64));
    expect(withEvidence("Verified", null)).toBe("Verified");
  });

  it("records RDAP responses", () => {
    const e = rdapEvidence({ success: false, expectedHash: "x", ip: "10.0.0.0/8", error: "nope",
      rdapProof: { ip: "10.0.0.0/8", rdapServer: "ARIN", queryTimestamp: "t", responseHash: "h", matchLocation: "not_found",
                   networkHandle: "NET-10", networkStartAddress: "10.0.0.0", networkEndAddress: "10.255.255.255", fullResponse: { a: 1 } } } as any,
      "10.0.0.0/8", "AB");
    expect(e).toMatchObject({ range: "10.0.0.0/8", rdap_server: "ARIN", network: { handle: "NET-10" }, response: { a: 1 }, success: false });
  });

  it("the validator stores evidence for every check and logs a failure for an invalid stored domain", async () => {
    const ca = await insertCA(db, { dns: "example.com" });
    db.raw.prepare("UPDATE certificate_authorities SET name_constraints_dns = ?, last_check_at = '2000-01-01T00:00:00Z' WHERE id = ?")
      .run(JSON.stringify(["example.com", "bad..domain"]), ca.id);
    vi.stubGlobal("fetch", vi.fn(async () => new Response("fail", { status: 500 })));
    await runValidator(env);

    const rows = db.raw.prepare("SELECT target, success, details FROM verification_log WHERE check_type = 'dns' ORDER BY id").all() as any[];
    expect(rows.map(r => [r.target, r.success])).toEqual([["example.com", 0], ["bad..domain", 0]]);
    const ref = EVIDENCE_REF.exec(rows[0].details)![1];
    const stored = db.raw.prepare("SELECT content FROM verification_evidence WHERE sha256 = ?").get(ref) as any;
    expect(await sha256(stored.content)).toBe(ref);
    expect(JSON.parse(stored.content).responses).toHaveLength(8);   // both names, by each resolver
    expect(rows[1].details).toMatch(/Invalid domain/);
    const ca2 = db.raw.prepare("SELECT consecutive_failures FROM certificate_authorities WHERE id = ?").get(ca.id) as any;
    expect(ca2.consecutive_failures).toBe(1);
  });
});
