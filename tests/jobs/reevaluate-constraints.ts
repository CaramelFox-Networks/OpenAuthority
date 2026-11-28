import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { makeCA, V4_ALL, V6_ALL } from "../helpers/certs";
import { parseCertificate } from "../../src/certificate";
import { reevaluateStoredConstraints } from "../../src/jobs/reevaluate-constraints";

// A CA as earlier versions of OpenAuthority would have stored it.
async function insertCA(
  db: ReturnType<typeof createTestD1>,
  pem: string,
  opts: {
    status?: string;
    storedDNS?: string[];
    storedIP?: string[];
    fingerprintOverride?: string;
    successfulCount?: number;
  } = {}
): Promise<number> {
  // Parse leniently: legacy rows may not satisfy the current policy, so take
  // fingerprints straight from the DER rather than via parseCertificate.
  const der = Uint8Array.from(
    atob(pem.replace(/-----[^-]+-----/g, "").replace(/\s/g, "")),
    c => c.charCodeAt(0)
  );
  const hex = (b: ArrayBuffer) => Buffer.from(b).toString("hex");
  const sha512 = hex(await crypto.subtle.digest("SHA-512", der));
  const sha256 = hex(await crypto.subtle.digest("SHA-256", der));
  const now = new Date().toISOString();

  const r = await db.prepare(`
    INSERT INTO certificate_authorities (
      fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number,
      not_before, not_after, pem_data, name_constraints_dns, name_constraints_ip,
      verified_at, last_check_at, created_at, status, consecutive_failures,
      successful_verification_count
    ) VALUES (?, ?, 'CN=Test', 'CN=Test', '01', ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
  `).bind(
    opts.fingerprintOverride ?? sha512,
    sha256,
    now,
    new Date(Date.now() + 1e10).toISOString(),
    pem,
    JSON.stringify(opts.storedDNS ?? ["example.com"]),
    JSON.stringify(opts.storedIP ?? []),
    now,
    now,
    now,
    opts.status ?? "active",
    opts.successfulCount ?? 40
  ).run();

  return r.meta.last_row_id;
}

function getCA(db: ReturnType<typeof createTestD1>, id: number) {
  return db.raw.prepare("SELECT * FROM certificate_authorities WHERE id = ?").get(id) as any;
}

function auditTypes(db: ReturnType<typeof createTestD1>, id: number): string[] {
  return (db.raw.prepare(
    "SELECT check_type FROM verification_log WHERE ca_id = ? ORDER BY id"
  ).all(id) as any[]).map(r => r.check_type);
}

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(() => {
  db = createTestD1();
  env = { DB: db };
  // No external anchors / notifications in tests
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
  vi.spyOn(console, "log").mockImplementation(() => {});
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("reevaluateStoredConstraints", () => {
  it("revokes a DNS-only CA that leaves IP addresses unconstrained", async () => {
    const id = await insertCA(db, await makeCA([{ dns: "example.com" }], []));

    const result = await reevaluateStoredConstraints(env);

    expect(result.revoked).toEqual([
      { id, reason: expect.stringMatching(/every IP address/) }
    ]);
    expect(getCA(db, id).status).toBe("revoked");
    expect(auditTypes(db, id)).toEqual(["certificate_revoked"]);
  });

  it("corrects IP constraints the old parser dropped and returns the CA to probation", async () => {
    const pem = await makeCA(
      [{ dns: "example.com" }, { ip: [192, 0, 2, 0, 255, 255, 255, 0] }],
      []
    );
    // Old parser stored permittedIP as [] for this certificate
    const id = await insertCA(db, pem, { storedIP: [], successfulCount: 40 });

    const result = await reevaluateStoredConstraints(env);

    expect(result.reprobated).toEqual([{
      id,
      before: { dns: ["example.com"], ip: [] },
      after: { dns: ["example.com"], ip: ["192.0.2.0/24"] }
    }]);

    const ca = getCA(db, id);
    expect(ca.status).toBe("probationary");
    expect(JSON.parse(ca.name_constraints_ip)).toEqual(["192.0.2.0/24"]);
    expect(ca.successful_verification_count).toBe(0);
    // Due immediately for the validator
    expect(ca.last_check_at).toBe("1970-01-01T00:00:00.000Z");
    expect(auditTypes(db, id)).toEqual(["constraints_reevaluated"]);
  });

  it("leaves compliant CAs with correct stored constraints untouched", async () => {
    const pem = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL]);
    const id = await insertCA(db, pem);
    const before = getCA(db, id);

    const result = await reevaluateStoredConstraints(env);

    expect(result).toMatchObject({ checked: 1, unchanged: 1, revoked: [], reprobated: [] });
    expect(getCA(db, id)).toEqual(before);
    expect(auditTypes(db, id)).toEqual([]);
  });

  it("revokes a CA whose stored PEM does not match its fingerprint", async () => {
    const pem = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL]);
    const id = await insertCA(db, pem, { fingerprintOverride: "00".repeat(64) });

    const result = await reevaluateStoredConstraints(env);

    expect(result.revoked[0]?.reason).toMatch(/fingerprint/);
    expect(getCA(db, id).status).toBe("revoked");
  });

  it("revokes a CA whose stored PEM no longer parses", async () => {
    const pem = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL]);
    const id = await insertCA(db, pem);
    db.raw.prepare("UPDATE certificate_authorities SET pem_data = 'garbage' WHERE id = ?").run(id);

    await reevaluateStoredConstraints(env);
    expect(getCA(db, id).status).toBe("revoked");
  });

  it("ignores CAs that are already revoked or expired", async () => {
    const pem = await makeCA([{ dns: "example.com" }], []);
    const revoked = await insertCA(db, pem, { status: "revoked" });
    const expired = await insertCA(
      db,
      await makeCA([{ dns: "example.org" }], [], { serialNumber: "02" }),
      { status: "expired" }
    );

    const result = await reevaluateStoredConstraints(env);

    expect(result.checked).toBe(0);
    expect(auditTypes(db, revoked)).toEqual([]);
    expect(auditTypes(db, expired)).toEqual([]);
  });

  it("report mode changes nothing", async () => {
    env.CONSTRAINT_REEVALUATION_MODE = "report";
    const bad = await insertCA(db, await makeCA([{ dns: "example.com" }], []));
    const drifted = await insertCA(
      db,
      await makeCA([{ dns: "example.org" }, { ip: [10, 0, 0, 0, 255, 0, 0, 0] }], [], { serialNumber: "02" }),
      { storedDNS: ["example.org"], storedIP: [] }
    );
    const snapshot = [getCA(db, bad), getCA(db, drifted)];

    const result = await reevaluateStoredConstraints(env);

    expect(result.mode).toBe("report");
    expect(result.revoked.map(r => r.id)).toEqual([bad]);
    expect(result.reprobated.map(r => r.id)).toEqual([drifted]);
    expect([getCA(db, bad), getCA(db, drifted)]).toEqual(snapshot);
    expect(db.raw.prepare("SELECT COUNT(*) AS n FROM verification_log").get()).toEqual({ n: 0 });
  });

  it("is idempotent", async () => {
    await insertCA(db, await makeCA([{ dns: "example.com" }], []));
    await insertCA(
      db,
      await makeCA([{ dns: "example.org" }, { ip: [10, 0, 0, 0, 255, 0, 0, 0] }], [], { serialNumber: "02" }),
      { storedDNS: ["example.org"], storedIP: [] }
    );

    await reevaluateStoredConstraints(env);
    const second = await reevaluateStoredConstraints(env);

    // The revoked CA is skipped; the corrected one now matches
    expect(second).toMatchObject({ checked: 1, unchanged: 1, revoked: [], reprobated: [] });
  });

  it("corrected CAs parse to the stored values", async () => {
    const pem = await makeCA(
      [{ dns: "example.org" }, { ip: [10, 0, 0, 0, 255, 0, 0, 0] }],
      []
    );
    const id = await insertCA(db, pem, { storedDNS: ["example.org"], storedIP: [] });
    await reevaluateStoredConstraints(env);

    const parsed = await parseCertificate(pem);
    const ca = getCA(db, id);
    expect(JSON.parse(ca.name_constraints_dns)).toEqual(parsed.nameConstraints.permittedDNS);
    expect(JSON.parse(ca.name_constraints_ip)).toEqual(parsed.nameConstraints.permittedIP);
  });
});
