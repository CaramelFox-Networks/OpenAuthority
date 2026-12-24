import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { makeCertWithForeignSignature, V4_ALL, V6_ALL } from "../helpers/certs";
import { insertCA, eligibleHistory, signingKeys, TestCA } from "../helpers/log";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { canonicalizeJSON } from "../../src/utils";
import { createHash } from "node:crypto";
import {
  buildRelease, buildPemBundle, publishLatestRelease, getLatestRelease, getOrPublishLatestRelease,
  verifyRelease, ReleaseUnavailableError
} from "../../src/trust/release";

let db: ReturnType<typeof createTestD1>;
let env: any;
let ca: TestCA;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  ca = await insertCA(db, { dns: "good.example" });
  await eligibleHistory(env, ca);
  await createCheckpoint(env);
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const latestCheckpoint = () => db.raw.prepare("SELECT * FROM transparency_checkpoints ORDER BY id DESC").get() as any;
const clone = <T>(x: T): T => JSON.parse(JSON.stringify(x));

describe("building releases", () => {
  it("sorts the PEM bundle by fingerprint", () => {
    const bundle = buildPemBundle([
      { subject: "CN=B", fingerprint_sha256: "bb", pem: "PEM-B" },
      { subject: "CN=A", fingerprint_sha256: "aa", pem: "PEM-A" }
    ]);
    expect(bundle).toBe("# Subject: CN=A\n# Fingerprint: aa\nPEM-A\n\n# Subject: CN=B\n# Fingerprint: bb\nPEM-B");
  });

  it("is unsigned, with a warning, when no key is configured", async () => {
    const r = await buildRelease({ DB: db } as any, latestCheckpoint());
    expect(r.signature).toBeNull();
    expect(console.warn).toHaveBeenCalledWith(expect.stringMatching(/release is unsigned/));
  });

  it("records an unsigned checkpoint as such", async () => {
    const r = await buildRelease(env, { ...latestCheckpoint(), signature: null });
    expect(r.manifest.checkpoint.signature).toBeNull();
  });

  it("excludes a CA whose log rows don't match the signed tree's leaves", async () => {
    // The 'added' entry's leaf, without touching any node the root is built from
    db.raw.prepare("UPDATE merkle_nodes SET hash = ? WHERE level = 0 AND idx = 0").run("ab".repeat(32));
    const r = await buildRelease(env, latestCheckpoint());
    expect(r.manifest.certificates).toHaveLength(0);
    expect(r.excluded).toEqual([expect.objectContaining({ ca_id: ca.id, reason: "Log rows do not match the leaves of the signed tree" })]);
  });
});

describe("publishing releases", () => {
  it("does nothing before the first checkpoint", async () => {
    expect(await publishLatestRelease({ DB: createTestD1() } as any)).toBeNull();
  });

  it("refuses a release that doesn't read back whole", async () => {
    await publishLatestRelease(env);   // creates the tables
    db.raw.exec("DELETE FROM trust_store_release_certificates; DELETE FROM trust_store_releases;");
    db.raw.exec(`CREATE TRIGGER drop_evidence AFTER INSERT ON trust_store_release_certificates
      BEGIN DELETE FROM trust_store_release_certificates WHERE rowid = NEW.rowid; END;`);
    await expect(publishLatestRelease(env)).rejects.toThrow(/did not read back complete/);
  });

  it("reads a release with no exclusions list as excluding nothing", async () => {
    await publishLatestRelease(env);
    db.raw.exec("UPDATE trust_store_releases SET excluded = NULL");
    expect((await getLatestRelease(env))!.excluded).toEqual([]);
  });

  it("rethrows unexpected read errors", async () => {
    await publishLatestRelease(env);
    db.raw.exec("ALTER TABLE trust_store_releases RENAME COLUMN manifest TO manifest_old");
    await expect(getLatestRelease(env)).rejects.toThrow(/no such column/);
  });
});

describe("getOrPublishLatestRelease", () => {
  it("returns null before the first checkpoint", async () => {
    expect(await getOrPublishLatestRelease({ DB: createTestD1() } as any)).toBeNull();
  });

  it("serves a complete release even if the checkpoint table is now empty", async () => {
    const first = (await getOrPublishLatestRelease(env))!;
    db.raw.exec("PRAGMA foreign_keys = OFF; DELETE FROM transparency_checkpoints;");
    expect((await getOrPublishLatestRelease(env))!.id).toBe(first.id);
  });

  it("accepts losing a publish race to another request", async () => {
    await publishLatestRelease(env);   // creates the tables
    const r = (await getLatestRelease(env))!;
    db.raw.exec("DELETE FROM trust_store_release_certificates; DELETE FROM trust_store_releases;");
    // Our insert fails as if a concurrent request had published first; then theirs is there.
    db.raw.exec(`CREATE TRIGGER race BEFORE INSERT ON trust_store_releases
      BEGIN SELECT RAISE(ABORT, 'UNIQUE constraint failed: trust_store_releases.checkpoint_id'); END;`);
    await expect(getOrPublishLatestRelease(env)).rejects.toThrow(ReleaseUnavailableError);
    await expect(getOrPublishLatestRelease(env)).rejects.toThrow(/no release after publishing/);

    db.raw.exec("DROP TRIGGER race");
    db.raw.prepare(`INSERT INTO trust_store_releases (id, checkpoint_id, manifest, manifest_sha256, signature, certificate_count, excluded, created_at)
      VALUES (?, ?, ?, ?, ?, ?, '[]', 'x')`).run(r.id, r.manifest.checkpoint.id, JSON.stringify(r.manifest), r.manifestSha256, r.signature, 1);
    db.raw.exec(`CREATE TRIGGER race BEFORE INSERT ON trust_store_releases
      BEGIN SELECT RAISE(ABORT, 'UNIQUE constraint failed: trust_store_releases.checkpoint_id'); END;`);
    // Their release is incomplete (no evidence yet) and ours can't replace it
    db.raw.exec(`CREATE TRIGGER keep BEFORE DELETE ON trust_store_releases BEGIN SELECT RAISE(IGNORE); END;`);
    await expect(getOrPublishLatestRelease(env)).rejects.toThrow(/latest release is incomplete/);
  });

  it("wraps other failures as 'unavailable' when there is nothing to fall back to", async () => {
    await publishLatestRelease(env);
    db.raw.exec("DELETE FROM trust_store_release_certificates; DELETE FROM trust_store_releases;");
    db.raw.exec(`CREATE TRIGGER fail BEFORE INSERT ON trust_store_releases BEGIN SELECT RAISE(ABORT, 'disk full'); END;`);
    await expect(getOrPublishLatestRelease(env)).rejects.toThrow(/disk full/);
  });
});

describe("offline verification", () => {
  let release: any;
  beforeEach(async () => { release = clone(await publishLatestRelease(env)); });

  const errorsAfter = async (mutate: (r: any) => void, key: string | undefined = env.SIGNING_PUBLIC_KEY) => {
    const t = clone(release);
    mutate(t);
    return (await verifyRelease(t, key)).errors.join("; ");
  };

  it("passes untouched, with or without a key", async () => {
    expect(await verifyRelease(release, env.SIGNING_PUBLIC_KEY)).toEqual({ valid: true, errors: [] });
    expect((await verifyRelease(release)).valid).toBe(true);
  });

  it("checks nothing further unless there is one evidence document per listed certificate", async () => {
    const mismatch = "Evidence documents do not match the certificate list";
    // One certificate listed many times over
    const t = clone(release);
    t.manifest.certificates = Array.from({ length: 500 }, () => t.manifest.certificates[0]);
    t.manifest.certificateCount = 500;
    t.manifestSha256 = createHash("sha256").update(canonicalizeJSON(t.manifest)).digest("hex");
    expect(await verifyRelease(t)).toEqual({ valid: false, errors: [mismatch] });
    // A document sent twice, one for a certificate that isn't listed, and none at all
    expect(await errorsAfter(r => { r.evidence.push(r.evidence[0]); }, undefined)).toBe(mismatch);
    expect(await errorsAfter(r => { r.evidence.push({ ...r.evidence[0], fingerprint_sha256: "00" }); }, undefined)).toBe(mismatch);
    expect(await errorsAfter(r => { r.evidence = []; }, undefined)).toMatch(new RegExp(`^${mismatch}; [0-9a-f]{16}: no evidence document$`));
  });

  it("does no more work for a caller's oversized rules or inclusion proof", async () => {
    const digest = vi.spyOn(crypto.subtle, "digest");
    const work = async (mutate: (r: any) => void) => {
      const t = clone(release);
      mutate(t);
      digest.mockClear();
      const { errors } = await verifyRelease(t);
      return { errors: errors.join("; "), digests: digest.mock.calls.length };
    };
    const normal = (await work(() => {})).digests;
    // Past 2^31 the 32-bit arithmetic of the proof check never ends it early
    const long = await work(r => {
      r.manifest.checkpoint.tree_size = 4_000_000_000;
      for (const e of r.evidence[0].entries) e.inclusion_proof = { leaf_index: e.tree_position, tree_size: 4_000_000_000, path: Array(5000).fill("") };
    });
    expect(long.errors).toMatch(/is not proven in the checkpoint/);
    expect(long.digests).toBeLessThanOrEqual(normal);
    expect((await work(r => { r.evidence[0].entries[0].inclusion_proof.path = Array(41).fill(""); })).errors).toMatch(/is not proven/);
    // The rules are used once per certificate, so an extra field must not be copied each time (a getter counts the copies)
    const t = clone(release);
    t.manifest.certificates = Array.from({ length: 50 }, (_, i) => ({ ...release.manifest.certificates[0], fingerprint_sha256: `${i}` }));
    t.evidence = t.manifest.certificates.map((c: any) => ({ fingerprint_sha256: c.fingerprint_sha256, pem: "", entries: [] }));
    const extra = vi.fn(() => 1);
    Object.defineProperty(t.manifest.rules, "extra", { enumerable: true, get: extra });
    expect((await verifyRelease(t)).valid).toBe(false);
    expect(extra.mock.calls.length).toBeLessThan(10);
  });

  it("requires signatures when a key is given", async () => {
    expect(await errorsAfter(r => { r.signature = null; })).toMatch(/Manifest signature/);
    expect(await errorsAfter(r => { r.manifest.checkpoint.signature = null; })).toMatch(/Checkpoint signature/);
    expect(await errorsAfter(() => {}, "not a key")).toMatch(/Manifest signature/);
  });

  it("checks the manifest's own consistency", async () => {
    expect(await errorsAfter(r => { r.manifest.generatedAt = "2000-01-01T00:00:00.000Z"; }, undefined)).toMatch(/Release time is not the checkpoint time/);
    expect(await errorsAfter(r => { r.manifest.certificateCount = 5; }, undefined)).toMatch(/certificateCount does not match/);
    expect(await errorsAfter(r => { r.manifest.checkpoint.timestamp = "x"; }, undefined)).toMatch(/Checkpoint hash does not match/);
  });

  it("requires one evidence document per certificate", async () => {
    expect(await errorsAfter(r => { r.evidence[0].fingerprint_sha256 = "00"; }, undefined)).toMatch(/no evidence document/);
  });

  it("checks each entry's CA, proof position and path", async () => {
    expect(await errorsAfter(r => { r.evidence[0].entries[0].ca_id = 99; }, undefined)).toMatch(/is for another CA/);
    expect(await errorsAfter(r => { r.evidence[0].entries[0].inclusion_proof.tree_size = 1; }, undefined)).toMatch(/not proven/);
    expect(await errorsAfter(r => {
      const e = r.evidence[0].entries[0];
      e.inclusion_proof.leaf_index = e.inclusion_proof.tree_size;
      e.tree_position = e.inclusion_proof.tree_size;
    }, undefined)).toMatch(/not proven/);
    expect(await errorsAfter(r => { r.evidence[0].entries[0].inclusion_proof.path.push("ab".repeat(32)); }, undefined)).toMatch(/not proven/);
  });

  it("re-checks that the evidence supports inclusion", async () => {
    expect(await errorsAfter(r => { r.evidence[0].entries.pop(); }, undefined))
      .toMatch(/evidence does not support inclusion/);
  });

  it("checks what the manifest says against the certificate, not against itself", async () => {
    expect(await errorsAfter(r => { r.manifest.certificates[0].not_after = "2099-01-01T00:00:00.000Z"; })).toMatch(/not_after is not the certificate's/);
    expect(await errorsAfter(r => { r.manifest.certificates[0].subject = "CN=Another"; })).toMatch(/subject is not the certificate's/);
    // Fractions of a second in not_after are no difference
    expect(await errorsAfter(r => { r.manifest.certificates[0].not_after = r.manifest.certificates[0].not_after.replace(".000Z", ".999Z"); }))
      .not.toMatch(/not_after/);
    expect(await errorsAfter(r => { r.manifest.certificates[0].not_after = "never"; })).toMatch(/not_after is not the certificate's/);
  });

  it("takes one plain PEM block for a certificate, and nothing beside it", async () => {
    const pemError = /its certificate is not one plain PEM block/;
    for (const change of [
      (p: string) => `# comment\n${p}`, (p: string) => `${p}\n${p}`, (p: string) => p.replace(/\n/g, "\r\n"), (p: string) => `${p}\n\n`,
      (p: string) => p.replace(/\n(?=[A-Za-z0-9+/=]+\n-----END)/, "")
    ]) {
      expect(await errorsAfter(r => { r.evidence[0].pem = change(r.evidence[0].pem); })).toMatch(change("") === "" ? pemError : /plain PEM block|can't be read/);
    }
    expect(await errorsAfter(r => { r.evidence[0].pem += "\n"; })).not.toMatch(/PEM block/);
    expect(await errorsAfter(r => { r.evidence[0].pem = "-----BEGIN CERTIFICATE-----\n!\n-----END CERTIFICATE-----"; })).toMatch(/its certificate can't be read/);
  });

  it("accepts only a self-signed root of the form a CA certificate must have", async () => {
    const key = await makeCertWithForeignSignature(release.evidence[0].pem, [{ dns: "good.example" }], [V4_ALL, V6_ALL]);
    expect(await errorsAfter(r => { r.evidence[0].pem = key; })).toMatch(/certificate not accepted: .*sign/i);
  });

  it("checks the manifest's type, order and time", async () => {
    expect(await errorsAfter(r => { r.manifest.type = "another"; })).toMatch(/Not a trust store release/);
    expect(await errorsAfter(r => { r.manifest.checkpoint.timestamp = "2026-02-30T00:00:00Z"; })).toMatch(/The checkpoint's time can't be read/);
    const second = await errorsAfter(r => {
      const other = { ...r.manifest.certificates[0], fingerprint_sha256: "00".repeat(32) };
      r.manifest.certificates.push(other);
      r.evidence.push({ ...r.evidence[0], fingerprint_sha256: other.fingerprint_sha256 });
    });
    expect(second).toMatch(/Certificates are not sorted by fingerprint/);
  });
});
