import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "./helpers/d1";
import { insertCA, eligibleHistory, signingKeys, appendAt } from "./helpers/log";
import { generateConsistencyProof } from "../src/merkle/consistency";
import { buildMerkleTree } from "../src/merkle/tree";
import { blocksForRange, pathRanges, consistencyRanges, createMerkleStore, appendLeavesStatements } from "../src/merkle/store";
import { createCheckpoint } from "../src/merkle/checkpoints";
import { backfillConsistencyProofs } from "../src/jobs/backfill-consistency-proofs";
import { runCron } from "../src/jobs/cron";
import { hexToBytes, p1363ToDer } from "../src/utils/crypto";
import { validateDomainStrict, requireValidDomain } from "../src/utils/domain";
import { parseIPv6 } from "../src/utils/ip";
import { canonicalizeJSON, canonicalizeString } from "../src/utils/json";
import { pagination } from "../src/utils/pagination";
import { checkRateLimit } from "../src/utils/rate-limit";
import { truncateUtf8, buildEntry, buildVerificationSummary, createAuditLogEntry, appendAuditEntries } from "../src/services/audit-service";
import { dnsEvidence, rdapEvidence, recordEvidence } from "../src/services/evidence";
import { verifyCertificateEligibility } from "../src/trust/eligibility";
import { MAX_AUDIT_LOG_ENTRY_SIZE } from "../src/config/constants";
import worker from "../src/index";

// Input guards and fallbacks, one module at a time.

const huge = <T>(arr: T[], length: number) => new Proxy(arr, { get: (t, p) => (p === "length" ? length : (t as any)[p]) });

beforeEach(() => {
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
});
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); });

describe("Merkle input guards", () => {
  it("refuses trees over the size limit", async () => {
    await expect(generateConsistencyProof(huge([], 1e12), 1, 1e12)).rejects.toThrow(/exceeds maximum/);
    await expect(buildMerkleTree(huge(["a"], 1e12))).rejects.toThrow(/exceeds maximum/);
  });

  it("rejects impossible ranges and sizes", () => {
    expect(() => blocksForRange({ start: 0, size: 0 })).toThrow(/empty range/);
    expect(() => pathRanges(3, 3)).toThrow(/outside tree/);
    expect(() => pathRanges(-1, 3)).toThrow(/outside tree/);
    expect(() => consistencyRanges(0, 3)).toThrow(/invalid consistency sizes/);
    expect(() => consistencyRanges(4, 3)).toThrow(/invalid consistency sizes/);
  });

  it("rejects ranges outside the stored tree, and has an empty root at size 0", async () => {
    const store = createMerkleStore({ DB: createTestD1() } as any);
    expect(await store.rootAt(0)).toBe("");
    await expect(store.hashRanges([{ start: 0, size: 2 }], 1)).rejects.toThrow(/outside tree of size 1/);
    await expect(store.hashRanges([{ start: -1, size: 1 }], 1)).rejects.toThrow(/outside tree/);
  });

  it("refuses to append over a store with a missing subtree", async () => {
    const db = createTestD1();
    // Leaf 0 is missing, so leaf 1 can't complete subtree 1:0
    await expect(appendLeavesStatements({ DB: db } as any, 1, ["ab".repeat(32)], "t")).rejects.toThrow(/missing subtree 0:0/);
  });
});

describe("jobs", () => {
  it("cron runs every step even when they fail", async () => {
    const env = { DB: { prepare: () => { throw new Error("db down"); }, batch: () => { throw new Error("db down"); } } } as any;
    await expect(runCron(env)).resolves.toBeUndefined();
    const failed = vi.mocked(console.error).mock.calls.map(c => String(c[0]));
    expect(failed.filter(m => m.startsWith("Cron step")).length).toBe(10);
  });

  it("regenerates a stored consistency proof it can't read", async () => {
    const db = createTestD1();
    const env = { DB: db, ...(await signingKeys()) } as any;
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("offline"); }));
    const ca = await insertCA(db);
    await eligibleHistory(env, ca, new Date(), { checks: 3 });
    await createCheckpoint(env);
    await appendAt(env, { caId: ca.id, checkType: "dns", target: "example.com", checkedAt: new Date(), details: "Verified" });
    await createCheckpoint(env);
    db.raw.exec("UPDATE transparency_checkpoints SET consistency_proof = '{not json' WHERE id = 2");
    await backfillConsistencyProofs(env);
    const stored = (db.raw.prepare("SELECT consistency_proof FROM transparency_checkpoints WHERE id = 2").get() as any).consistency_proof;
    expect(JSON.parse(stored).proof.oldSize).toBeGreaterThan(0);
  });
});

describe("utils", () => {
  it("hex and DER helpers", () => {
    expect(() => hexToBytes("abc")).toThrow(/Invalid hex/);
    // The largest DER form: both integers need a leading zero
    const der = p1363ToDer(new Uint8Array(64).fill(0xff));
    expect([...der.slice(0, 4)]).toEqual([0x30, 70, 0x02, 33]);
  });

  it("domain validation edge cases", () => {
    expect(validateDomainStrict("a".repeat(63) + "." + "b".repeat(63) + "." + "c".repeat(63) + "." + "d".repeat(63)).error)
      .toMatch(/exceeds maximum length of 253/);
    expect(validateDomainStrict("ab$c.example").error).toMatch(/contains invalid characters/);
    expect(validateDomainStrict("ab--c.example").error).toMatch(/double-hyphen/);
    expect(validateDomainStrict("xn--bcher-kva.example").isValid).toBe(true);
    expect(() => requireValidDomain("-bad-.example")).toThrow(/^DNS validation failed/);
    expect(requireValidDomain("Example.COM")).toBe("example.com");
  });

  it("IPv6 parsing rejects bad characters and oversized groups", () => {
    expect(() => parseIPv6("2001:db8::g")).toThrow(/Invalid IPv6/);
    expect(() => parseIPv6("2001:db8::12345")).toThrow(/Invalid IPv6/);
  });

  it("RFC 8785 canonicalization edge cases", () => {
    let deep: any = 1;
    for (let i = 0; i < 102; i++) deep = [deep];
    expect(() => canonicalizeJSON(deep)).toThrow(/max recursion depth/);
    expect(canonicalizeJSON({ ab: 1, a: 2 })).toBe('{"a":2,"ab":1}');
    expect(() => canonicalizeString("\uD800a")).toThrow(/high surrogate not followed by low surrogate/);
  });

  it("pagination falls back to defaults for non-numbers", () => {
    expect(pagination("2", null)).toEqual({ page: 1, limit: 50, offset: 0 });
  });

  it("the rate limiter refuses if the counter can't be read", async () => {
    const env = { DB: { prepare: () => ({ bind: () => ({ first: async () => null, run: async () => ({}) }), all: async () => ({ results: [] }) }), batch: async () => [] } } as any;
    expect(await checkRateLimit(env, "x")).toEqual({ allowed: false, remaining: 0 });
  });
});

describe("audit service", () => {
  it("truncates on a character boundary", () => {
    expect(truncateUtf8("short", 10)).toBe("short");
    expect(truncateUtf8("ééé", 5)).toBe("éé");
  });

  it("trims details that escaping makes six times longer (it used to give up)", () => {
    const e = buildEntry({ caId: 1, checkType: "dns", target: "t", success: true, details: "\u0001".repeat(MAX_AUDIT_LOG_ENTRY_SIZE),
      checkedAt: "t", nonce: "n", treePosition: 0 });
    expect(new TextEncoder().encode(e.canonical).length).toBeLessThanOrEqual(MAX_AUDIT_LOG_ENTRY_SIZE);
    expect(e.details.endsWith("...")).toBe(true);
    // The longest prefix that fits: one more character would not
    const longer = canonicalizeJSON({ ...e.obj, details: e.details.slice(0, -3) + "\u0001..." });
    expect(new TextEncoder().encode(longer).length).toBeGreaterThan(MAX_AUDIT_LOG_ENTRY_SIZE);
  });

  it("refuses an entry whose fixed fields alone are over the limit", () => {
    expect(() => buildEntry({ caId: 1, checkType: "dns", target: "t".repeat(MAX_AUDIT_LOG_ENTRY_SIZE), success: true, details: "x",
      checkedAt: "t", nonce: "n", treePosition: 0 })).toThrow(/cannot be made to fit/);
  });

  it("gives up after repeated position conflicts, and rethrows other errors", async () => {
    let calls = 0;
    const stmt: any = { first: async () => ({ m: null }), all: async () => ({ results: [] }) };
    stmt.bind = () => stmt;
    const fail = (msg: string) => ({ prepare: () => stmt, batch: async () => { calls++; throw new Error(msg); } });
    await expect(createAuditLogEntry({ DB: fail("UNIQUE constraint failed: x") } as any, 1, "dns", "t", true, "d"))
      .rejects.toThrow(/failed after 6 attempts/);
    expect(calls).toBe(6);
    await expect(createAuditLogEntry({ DB: fail("disk I/O error") } as any, 1, "dns", "t", true, "d")).rejects.toThrow(/disk I\/O/);
    expect(calls).toBe(7);
  });

  it("appends nothing for a plan with nothing to write", async () => {
    const db = createTestD1();
    expect(await appendAuditEntries({ DB: db } as any, async () => null)).toEqual([]);
    expect(await createMerkleStore({ DB: db } as any).size()).toBe(0);
  });

  it("plans again when another writer appends after the plan read its state", async () => {
    const db = createTestD1();
    const env = { DB: db } as any;
    const ca = await insertCA(db);
    let calls = 0;
    const appended = await appendAuditEntries(env, async () => {
      const { status } = db.raw.prepare("SELECT status FROM certificate_authorities WHERE id = ?").get(ca.id) as any;
      if (++calls === 1) {
        // Another run revokes the CA, with its log entry, right after the read above
        db.raw.exec("UPDATE certificate_authorities SET status = 'revoked'");
        await appendAt(env, { caId: ca.id, checkType: "certificate_revoked", target: "t", checkedAt: new Date(), details: "d" });
      }
      return status === "active"
        ? { statements: [], entries: [{ caId: ca.id, checkType: "certificate_revoked", target: "t", success: false, details: "again" }] }
        : null;
    });
    expect(calls).toBe(2);
    expect(appended).toEqual([]);
    expect(await createMerkleStore(env).size()).toBe(1);
  });

  it("summarises the self-check", () => {
    expect(buildVerificationSummary(true, false, 3, 3, [], "")).toBe("FAILED: Merkle tree root does not match latest checkpoint.");
    expect(buildVerificationSummary(true, true, 3, 3, [{ type: "rekor", valid: true }, { type: "rekor", valid: false }], ""))
      .toBe("VERIFIED: 3/3 entries validated. Merkle root matches checkpoint. 1/2 Rekor anchors confirmed.");
  });
});

describe("evidence documents", () => {
  it("fill in defaults for sparse results", () => {
    const d = dnsEvidence({ success: false, resolverResults: [{ resolver: "r", success: false } as any] }, "AB");
    expect(d.domain).toBe("");
    expect(d.responses).toEqual([{ resolver: "r", query: "", ok: false }]);
    expect(dnsEvidence({ success: true, domain: "d" }, "ab").responses).toEqual([]);
    const r = rdapEvidence({ success: true, rdapProof: { rdapServer: "ARIN" } } as any, "192.0.2.0/24", "AB");
    expect(r).toMatchObject({ range: "192.0.2.0/24", expected_hash: "ab", response: null });
  });

  it("are optional: a storage failure is logged and the check goes on", async () => {
    const doc = dnsEvidence({ success: true, domain: "d" }, "ab");
    const broken = (msg: string) => ({ DB: { batch: async () => { throw new Error(msg); }, prepare: () => { throw new Error(msg); } } }) as any;
    expect(await recordEvidence(broken("no such table: verification_evidence"), 1, doc)).toBeNull();
    expect(console.error).toHaveBeenLastCalledWith(expect.stringMatching(/apply migrations\/0003/), expect.anything());
    expect(await recordEvidence(broken("disk full"), 1, doc)).toBeNull();
    expect(console.error).toHaveBeenLastCalledWith("Failed to store verification evidence:", expect.anything());
  });
});

describe("certificate eligibility", () => {
  let db: ReturnType<typeof createTestD1>;
  let env: any;
  beforeEach(async () => {
    db = createTestD1();
    env = { DB: db, ...(await signingKeys()) };
    vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("offline"); }));
  });

  it("looks up the expiry when the caller doesn't have it, and fails for unknown CAs", async () => {
    const ca = await insertCA(db);
    await eligibleHistory(env, ca);
    await createCheckpoint(env);
    const known = await verifyCertificateEligibility(env, { id: ca.id, status: "active", fingerprint_sha256: ca.fingerprint_sha256 } as any);
    expect(known.eligible).toBe(true);
    const unknown = await verifyCertificateEligibility(env, { id: 999, status: "active", fingerprint_sha256: "00" } as any);
    expect(unknown).toEqual({ eligible: false, reason: "Certificate not found" });
  });

  it("refuses when the stored tree doesn't reproduce the checkpoint", async () => {
    const ca = await insertCA(db);
    await eligibleHistory(env, ca);
    await createCheckpoint(env);
    db.raw.exec(`UPDATE merkle_nodes SET hash = '${"ab".repeat(32)}' WHERE idx = 0`);
    const r = await verifyCertificateEligibility(env, { ...ca, status: "active" } as any);
    expect(r).toEqual({ eligible: false, reason: "Stored tree does not reproduce the latest checkpoint" });
  });
});

describe("public routes", () => {
  it("serve an empty key and validate an empty domain", async () => {
    const env = { DB: createTestD1() } as any;
    const key = await (await worker.fetch(new Request("https://x/api/transparency/public-key"), env)).json() as any;
    expect(key.publicKey).toBeNull();
    const v = await (await worker.fetch(new Request("https://x/api/validate-domain"), env)).json() as any;
    expect(v.isValid).toBe(false);
  });

  it("route uploads, exports and snapshots through the worker", async () => {
    const env = { DB: createTestD1() } as any;
    expect((await worker.fetch(new Request("https://x/api/upload", { method: "POST", body: new FormData() }), env)).status).toBe(400);
    expect((await worker.fetch(new Request("https://x/api/export?format=pem"), env)).status).toBe(503);
    expect((await worker.fetch(new Request("https://x/api/snapshot"), env)).status).toBe(503);
  });
});
