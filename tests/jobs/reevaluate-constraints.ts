import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { makeCA, V4_ALL, V6_ALL } from "../helpers/certs";
import { parseCertificate } from "../../src/certificate";
import { reevaluateStoredConstraints } from "../../src/jobs/reevaluate-constraints";
import { REEVALUATION_REVOCATION_PREFIX } from "../../src/trust/log-eligibility";
import { createAuditLogEntry } from "../../src/services";
import { verifyCertificateEligibility } from "../../src/trust";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { appendAt, DAY, HOUR } from "../helpers/log";

// Fails the current policy: email constraint outside every permitted DNS name.
const nonCompliant = (serialNumber = "01") =>
  makeCA([{ dns: "example.com" }, { email: "gmail.com" }], [], { serialNumber });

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
  it("revokes a CA that fails the current policy", async () => {
    const id = await insertCA(db, await nonCompliant());

    const result = await reevaluateStoredConstraints(env);

    expect(result.revoked).toEqual([
      { id, reason: expect.stringMatching(/not within any permitted DNS name/) }
    ]);
    expect(getCA(db, id).status).toBe("revoked");
    expect(auditTypes(db, id)).toEqual(["certificate_revoked"]);
  });

  it("revokes a CA whose key the key policy no longer accepts (ECDSA P-256), and its releases leave it out", async () => {
    const id = await insertCA(db, await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { p256: true }));
    const result = await reevaluateStoredConstraints(env);
    expect(result.revoked).toEqual([
      { id, reason: expect.stringMatching(/key or signature algorithm is not accepted: ECDSA P-256 keys are not accepted/) }
    ]);
    expect(getCA(db, id).status).toBe("revoked");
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
    const bad = await insertCA(db, await nonCompliant());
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
    await insertCA(db, await nonCompliant());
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

// ------------------------------------------------------------------
// Reinstatement of CAs this job revoked under an earlier, stricter policy
// ------------------------------------------------------------------

/** Write the audit history of a CA that was promoted and then policy-revoked. */
async function policyRevoked(id: number, opts: { promoted?: boolean; reason?: string } = {}) {
  await createAuditLogEntry(env, id, "certificate_added", "CN=Test", true, "added");
  if (opts.promoted ?? true) {
    await createAuditLogEntry(env, id, "certificate_promoted", "CN=Test", true, "promoted");
  }
  await createAuditLogEntry(
    env, id, "certificate_revoked", "CN=Test", false,
    opts.reason ??
      `${REEVALUATION_REVOCATION_PREFIX}Certificate permits no IP addresses but does not exclude them, ` +
      `so it would be trusted for every IP address. Add 0.0.0.0/0 and ::/0 to excludedSubtrees. ` +
      `Previous status: ${opts.promoted ?? true ? "active" : "probationary"}.`
  );
}

describe("reinstating policy-revoked CAs", () => {
  it("restores a previously active CA that now satisfies the policy", async () => {
    // WinterFox shape: DNS-only, no IP exclusion — revoked under the old rule
    const id = await insertCA(db, await makeCA([{ dns: ".winterfox.tech" }], []), {
      status: "revoked", storedDNS: [".winterfox.tech"], successfulCount: 193
    });
    await policyRevoked(id);

    const result = await reevaluateStoredConstraints(env);

    expect(result.reinstated).toEqual([{ id, status: "active", revocationEntryId: expect.any(Number) }]);
    const ca = getCA(db, id);
    expect(ca.status).toBe("active");
    expect(ca.successful_verification_count).toBe(193);
    expect(ca.consecutive_failures).toBe(0);
    expect(ca.last_check_at).toBe("1970-01-01T00:00:00.000Z"); // re-verified on this tick
    expect(auditTypes(db, id).at(-1)).toBe("certificate_reinstated");
  });

  it("restores the CaramelFox shape (DNS + email under the same domain)", async () => {
    const id = await insertCA(db, await makeCA([
      { dns: ".caramelfox.net" }, { dns: "caramelfox.net" },
      { email: ".caramelfox.net" }, { email: "caramelfox.net" }
    ], []), { status: "revoked", storedDNS: [".caramelfox.net", "caramelfox.net"] });
    await policyRevoked(id, {
      reason: `${REEVALUATION_REVOCATION_PREFIX}Permitted rfc822Name name constraints cannot be verified by OpenAuthority. Previous status: active.`
    });

    await reevaluateStoredConstraints(env);
    expect(getCA(db, id).status).toBe("active");
  });

  it("restores a never-promoted CA to probation", async () => {
    const id = await insertCA(db, await makeCA([{ dns: "example.com" }], []), { status: "revoked" });
    await policyRevoked(id, { promoted: false });

    await reevaluateStoredConstraints(env);
    expect(getCA(db, id).status).toBe("probationary");
  });

  it("takes the earlier status from the revocation's entry", async () => {
    // Promoted before, but back in probation when it was revoked; and an older entry, which doesn't say
    for (const [serialNumber, end] of [["02", " Previous status: probationary."], ["03", ""]]) {
      const id = await insertCA(db, await makeCA([{ dns: "example.com" }], [], { serialNumber }), { status: "revoked" });
      await policyRevoked(id, { reason: `${REEVALUATION_REVOCATION_PREFIX}Old rule.${end}` });
      await reevaluateStoredConstraints(env);
      expect(getCA(db, id).status).toBe("probationary");
    }
  });

  it("restores to probation, with corrected constraints, if stored constraints were wrong", async () => {
    const pem = await makeCA([{ dns: "example.org" }, { ip: [10, 0, 0, 0, 255, 0, 0, 0] }], []);
    const id = await insertCA(db, pem, {
      status: "revoked", storedDNS: ["example.org"], storedIP: [], successfulCount: 50
    });
    await policyRevoked(id);

    await reevaluateStoredConstraints(env);

    const ca = getCA(db, id);
    expect(ca.status).toBe("probationary");
    expect(JSON.parse(ca.name_constraints_ip)).toEqual(["10.0.0.0/8"]);
    expect(ca.successful_verification_count).toBe(0);
  });

  it("does not reinstate CAs revoked for verification failures", async () => {
    const id = await insertCA(db, await makeCA([{ dns: "example.com" }], []), { status: "revoked" });
    await policyRevoked(id, {
      reason: "Certificate revoked after 3 consecutive verification failures. Last error: no TXT record"
    });

    const result = await reevaluateStoredConstraints(env);
    expect(result.reinstated).toEqual([]);
    expect(getCA(db, id).status).toBe("revoked");
  });

  it("does not reinstate when a later status event superseded the policy revocation", async () => {
    const id = await insertCA(db, await makeCA([{ dns: "example.com" }], []), { status: "revoked" });
    await policyRevoked(id);
    await createAuditLogEntry(env, id, "certificate_revoked", "CN=Test", false,
      "Certificate revoked after 3 consecutive verification failures.");

    await reevaluateStoredConstraints(env);
    expect(getCA(db, id).status).toBe("revoked");
  });

  it("does not reinstate expired certificates", async () => {
    const id = await insertCA(db, await makeCA([{ dns: "example.com" }], []), { status: "revoked" });
    db.raw.prepare("UPDATE certificate_authorities SET not_after = '2020-01-01T00:00:00.000Z' WHERE id = ?").run(id);
    await policyRevoked(id);

    await reevaluateStoredConstraints(env);
    expect(getCA(db, id).status).toBe("revoked");
  });

  it("leaves policy-revoked CAs revoked if they still fail the policy", async () => {
    const id = await insertCA(db, await nonCompliant(), { status: "revoked" });
    await policyRevoked(id);
    const before = auditTypes(db, id);

    const result = await reevaluateStoredConstraints(env);
    expect(result.reinstated).toEqual([]);
    expect(getCA(db, id).status).toBe("revoked");
    expect(auditTypes(db, id)).toEqual(before);
  });

  it("report mode only reports reinstatements", async () => {
    env.CONSTRAINT_REEVALUATION_MODE = "report";
    const id = await insertCA(db, await makeCA([{ dns: "example.com" }], []), { status: "revoked" });
    await policyRevoked(id);
    const before = auditTypes(db, id);

    const result = await reevaluateStoredConstraints(env);
    expect(result.reinstated.map(r => r.id)).toEqual([id]);
    expect(getCA(db, id).status).toBe("revoked");
    expect(auditTypes(db, id)).toEqual(before);
  });

  it("reinstates once", async () => {
    const id = await insertCA(db, await makeCA([{ dns: "example.com" }], []), { status: "revoked" });
    await policyRevoked(id);

    await reevaluateStoredConstraints(env);
    const second = await reevaluateStoredConstraints(env);

    expect(second.reinstated).toEqual([]);
    expect(auditTypes(db, id).filter(t => t === "certificate_reinstated")).toHaveLength(1);
  });

  it("a reinstated active CA is export-eligible again", async () => {
    const pem = await makeCA([{ dns: ".winterfox.tech" }], []);
    const id = await insertCA(db, pem, { status: "revoked", storedDNS: [".winterfox.tech"] });
    const fp = getCA(db, id).fingerprint_sha256;
    const now = Date.now();
    await appendAt(env, { caId: id, checkType: "certificate_added", target: "CN=Test", checkedAt: new Date(now - 10 * DAY),
      details: `Certificate added to trust store. Subject: CN=Test, Fingerprint: ${fp}` });
    for (let i = 27; i >= 0; i--) {
      await appendAt(env, { caId: id, checkType: "dns", target: "winterfox.tech", checkedAt: new Date(now - 2 * HOUR - i * 6 * HOUR), details: "Verified" });
    }
    await appendAt(env, { caId: id, checkType: "certificate_promoted", target: "CN=Test", checkedAt: new Date(now - HOUR), details: "promoted" });
    await appendAt(env, { caId: id, checkType: "certificate_revoked", target: "CN=Test", success: false,
      checkedAt: new Date(now - HOUR / 2), details: `${REEVALUATION_REVOCATION_PREFIX}old rule Previous status: active.` });
    await createCheckpoint(env);

    const ca = () => getCA(db, id);
    expect((await verifyCertificateEligibility(env, ca())).eligible).toBe(false);

    await reevaluateStoredConstraints(env);
    // Eligibility only counts checkpointed entries
    expect((await verifyCertificateEligibility(env, ca())).reason).toMatch(/Log status is revoked/);
    await createCheckpoint(env);
    expect(await verifyCertificateEligibility(env, ca())).toEqual({ eligible: true });
  }, 30000);
});

describe("stored data and concurrent runs", () => {
  it("returns a CA to probation when its stored constraint lists can't be read", async () => {
    const pem = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL]);
    const id = await insertCA(db, pem);
    db.raw.prepare("UPDATE certificate_authorities SET name_constraints_dns = 'not json', name_constraints_ip = '[1]' WHERE id = ?").run(id);
    const result = await reevaluateStoredConstraints(env);
    expect(result.reprobated).toEqual([{ id, before: { dns: [], ip: [] }, after: { dns: ["example.com"], ip: [] } }]);
    expect(JSON.parse(getCA(db, id).name_constraints_dns)).toEqual(["example.com"]);
  });

  it("logs each change once when two runs overlap", async () => {
    const revokeId = await insertCA(db, await nonCompliant());
    const fixId = await insertCA(db, await makeCA([{ dns: "example.com" }, { ip: [192, 0, 2, 0, 255, 255, 255, 0] }], [], { serialNumber: "02" }), { storedIP: [] });
    const backId = await insertCA(db, await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { serialNumber: "03" }), { status: "revoked" });
    await policyRevoked(backId);
    const [a, b] = await Promise.all([reevaluateStoredConstraints(env), reevaluateStoredConstraints(env)]);
    // Both runs saw the CA to revoke, so the second one did have a change to skip
    expect([a, b].map(r => r.revoked.map(x => x.id))).toEqual([[revokeId], [revokeId]]);
    expect(auditTypes(db, revokeId)).toEqual(["certificate_revoked"]);
    expect(auditTypes(db, fixId)).toEqual(["constraints_reevaluated"]);
    expect(auditTypes(db, backId)).toEqual(["certificate_added", "certificate_promoted", "certificate_revoked", "certificate_reinstated"]);
  });

  it("changes no CA whose log entry can't be written, and does it on the next run", async () => {
    const revokeId = await insertCA(db, await nonCompliant());
    db.raw.exec("CREATE TRIGGER full BEFORE INSERT ON verification_log BEGIN SELECT RAISE(ABORT, 'disk full'); END;");
    await expect(reevaluateStoredConstraints(env)).rejects.toThrow(/disk full/);
    expect(getCA(db, revokeId).status).toBe("active");
    db.raw.exec("DROP TRIGGER full");
    await reevaluateStoredConstraints(env);
    expect(getCA(db, revokeId).status).toBe("revoked");
    expect(auditTypes(db, revokeId)).toEqual(["certificate_revoked"]);

    const failsThenWorks = async (type: string, id: number, status: string) => {
      db.raw.exec(`CREATE TRIGGER full BEFORE INSERT ON verification_log WHEN NEW.check_type = '${type}' BEGIN SELECT RAISE(ABORT, 'disk full'); END;`);
      await expect(reevaluateStoredConstraints(env)).rejects.toThrow(/disk full/);
      expect(getCA(db, id).status).toBe(status);
      db.raw.exec("DROP TRIGGER full");
      await reevaluateStoredConstraints(env);
      expect(auditTypes(db, id).filter(t => t === type)).toHaveLength(1);
    };
    const fixId = await insertCA(db, await makeCA([{ dns: "example.com" }, { ip: [192, 0, 2, 0, 255, 255, 255, 0] }], [], { serialNumber: "02" }), { storedIP: [] });
    await failsThenWorks("constraints_reevaluated", fixId, "active");
    expect(getCA(db, fixId).status).toBe("probationary");
    const backId = await insertCA(db, await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { serialNumber: "03" }), { status: "revoked" });
    await policyRevoked(backId);
    await failsThenWorks("certificate_reinstated", backId, "revoked");
    expect(getCA(db, backId).status).toBe("active");
  });
});
