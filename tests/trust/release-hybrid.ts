import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, eligibleHistory, signingKeys, hybridSeeds, appendAt } from "../helpers/log";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { publishLatestRelease, verifyRelease, buildRelease, RELEASE_FORMAT, LEGACY_RELEASE_FORMAT } from "../../src/trust/release";
import { loadLogKeys } from "../../src/crypto/log-keys";
import worker from "../../src/index";

// Release format 5: releases for checkpoints from the key transition on, signed with Ed25519 + ML-DSA-65

let db: ReturnType<typeof createTestD1>;
let legacy: any, both: any;

beforeEach(async () => {
  db = createTestD1();
  legacy = { DB: db, ...(await signingKeys()) };
  both = { ...legacy, ...hybridSeeds() };
  vi.stubGlobal("fetch", vi.fn(async () => { throw new Error("network disabled in tests"); }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  const ca = await insertCA(db, { dns: "example.com", serial: "01" });
  await eligibleHistory(legacy, ca);
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const bump = () => appendAt(legacy, { caId: 1, checkType: "dns", target: "example.com", checkedAt: new Date(), details: "Verified" });
const call = (path: string, env: any, init?: RequestInit) => worker.fetch(new Request(`https://openauthority.dev${path}`, init), env);

describe("release format 5", () => {
  it("is signed with both hybrid keys, over a manifest that carries the checkpoint's hybrid signatures", async () => {
    await createCheckpoint(legacy);
    const old = (await publishLatestRelease(legacy))!;
    expect(old.manifest.release_format).toBe(LEGACY_RELEASE_FORMAT);
    expect(old.signatureAlgorithm).toBe("ECDSA-P256-SHA256");

    await bump();
    const cp = (await createCheckpoint(both))!;                       // the transition
    const r = (await publishLatestRelease(both))!;
    expect(r.manifest.release_format).toBe(RELEASE_FORMAT);
    expect(r.manifest.certificateCount).toBe(1);
    expect(r.signature).toBeNull();
    expect(r.signatureAlgorithm).toBe("Ed25519+ML-DSA-65");
    expect(r.manifest.checkpoint.signatures).toEqual(JSON.parse(cp.signatures!));
    expect(r.manifest.checkpoint.signature).toBe(cp.signature);   // the transition's P-256 signature, as published

    const keys = (await loadLogKeys(both))!;
    const all = { p256: legacy.SIGNING_PUBLIC_KEY, logKeys: keys.publicKeys, transitionCheckpointId: cp.id };
    expect(await verifyRelease(r, all)).toEqual({ valid: true, errors: [] });
    // The P-256 release from before the transition still verifies, with the same keys
    expect(await verifyRelease(old, all)).toEqual({ valid: true, errors: [] });

    // Its checkpoint's place relative to the transition, and the transition's own P-256 signature
    expect((await verifyRelease(r, { ...all, transitionCheckpointId: cp.id + 1 })).errors)
      .toEqual([`Signed with the hybrid keys, but checkpoint ${cp.id} is before the key transition (checkpoint ${cp.id + 1})`]);
    expect((await verifyRelease(r, { ...all, transitionCheckpointId: cp.id - 1 })).errors)
      .toEqual(["Checkpoint signed with the P-256 key after the key transition"]);
    const wrong = "The key transition's P-256 signature does not verify";
    expect((await verifyRelease(r, { ...all, p256: (await signingKeys()).SIGNING_PUBLIC_KEY })).errors).toEqual([wrong]);
    const without = structuredClone(r);
    without.manifest.checkpoint.signature = null as any;
    expect((await verifyRelease(without, all)).errors).toContain(wrong);

    // P-256 alone can't check it
    expect((await verifyRelease(r, legacy.SIGNING_PUBLIC_KEY)).errors)
      .toEqual([expect.stringMatching(/signed with the hybrid log keys .* their public keys are needed/)]);
    // Both signatures are required, on the manifest and on the checkpoint
    const other = (await loadLogKeys(hybridSeeds(4) as any))!;
    expect((await verifyRelease(r, { logKeys: other.publicKeys })).errors).toEqual([
      "Manifest signature does not verify: the Ed25519 signature does not verify",
      "Checkpoint signature does not verify: the Ed25519 signature does not verify"
    ]);
    const noPq = { ...r, signatures: { ed25519: r.signatures!.ed25519 } as any };
    expect((await verifyRelease(noPq, all)).errors).toEqual(["Manifest signature does not verify: no Ed25519 and ML-DSA-65 signatures"]);
    const { signatures: _dropped, ...unsignedCheckpoint } = r.manifest.checkpoint;
    const tampered = { ...r, manifest: { ...r.manifest, checkpoint: unsignedCheckpoint } };
    expect((await verifyRelease(tampered, all)).errors).toContain("Checkpoint signature does not verify: no Ed25519 and ML-DSA-65 signatures");
    // Without keys only the structure is checked
    expect(await verifyRelease(r)).toEqual({ valid: true, errors: [] });
  });

  it("refuses a format it doesn't know, and a manifest hash that isn't the manifest's", async () => {
    await createCheckpoint(legacy);
    const r = (await publishLatestRelease(legacy))!;
    for (const format of [RELEASE_FORMAT + 1, 4.5, "4", 1, 0, -7, null]) {
      const t = structuredClone(r) as any;
      t.manifest.release_format = format;
      expect((await verifyRelease(t)).errors).toContain(`Release format ${format} is not known`);
    }
    for (const manifestSha256 of ["00", undefined as unknown as string]) {
      expect((await verifyRelease({ ...r, manifestSha256 })).errors).toEqual(["manifestSha256 is not the SHA-256 of the manifest"]);
    }
  });

  it("refuses a P-256-only release for a checkpoint at or after the transition", async () => {
    await createCheckpoint(legacy);
    const old = (await publishLatestRelease(legacy))!;
    const id = old.manifest.checkpoint.id;
    expect(await verifyRelease(old, { p256: legacy.SIGNING_PUBLIC_KEY, transitionCheckpointId: id + 1 })).toEqual({ valid: true, errors: [] });
    expect((await verifyRelease(old, { p256: legacy.SIGNING_PUBLIC_KEY, transitionCheckpointId: id })).errors)
      .toEqual([`Signed only with the P-256 key, but checkpoint ${id} is not before the key transition (checkpoint ${id})`]);
  });

  it("can't be built without the hybrid keys", async () => {
    await createCheckpoint(legacy);
    await bump();
    const cp = (await createCheckpoint(both))!;
    await expect(buildRelease(legacy, cp)).rejects.toThrow(/LOG_ED25519_SEED and LOG_MLDSA65_SEED are not configured/);
  });

  it("is served with its signatures, and verified by the snapshot endpoint", async () => {
    await createCheckpoint(legacy);
    await bump();
    await createCheckpoint(both);
    const res = await call("/api/v2/export?format=json", both);
    expect(res.headers.get("X-Manifest-Signature")).toBe("hybrid");
    expect(res.headers.get("X-Manifest-Signature-Algorithm")).toBe("Ed25519+ML-DSA-65");
    const exp = await res.json() as any;
    expect(exp.release.signature).toBeNull();
    expect(Object.keys(exp.release.signatures)).toEqual(["ed25519", "ml-dsa-65"]);
    expect(exp.manifest.signatures).toEqual(exp.release.signatures);
    expect(exp._verification.signatureAlgorithm).toBe("Ed25519+ML-DSA-65");

    const snapshot = await (await call("/api/transparency/snapshot", both)).json() as any;
    expect(snapshot.signatureAlgorithm).toBe("Ed25519+ML-DSA-65");
    expect(snapshot.treeHead.signatures).toEqual(snapshot.manifest.checkpoint.signatures);
    const verify = async (body: object) => (await call("/api/transparency/verify-snapshot", both, {
      method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body)
    })).json() as Promise<any>;
    expect(await verify({ snapshot })).toMatchObject({ valid: true, errors: [] });
    const keys = (await loadLogKeys(both))!;
    expect(await verify({ snapshot, logKeys: keys.publicKeys })).toMatchObject({ valid: true });
    const other = (await loadLogKeys(hybridSeeds(4) as any))!;
    expect(await verify({ snapshot, logKeys: other.publicKeys })).toMatchObject({ valid: false });
    expect((await verify({ snapshot, publicKey: legacy.SIGNING_PUBLIC_KEY })).errors[0]).toMatch(/public keys are needed/);
  });
});
