/**
 * Build realistic log histories for tests: real certificates, entries at
 * chosen times written through the same append path as production, real
 * checkpoints, and a real signing key.
 */
import "reflect-metadata";
import * as x509 from "@peculiar/x509";
import { createTestD1 } from "./d1";
import { makeCA, V4_ALL, V6_ALL, Name } from "./certs";
import { buildEntry } from "../../src/services/audit-service";
import { computeLeafHash } from "../../src/merkle/tree";
import { createMerkleStore, appendLeafStatements } from "../../src/merkle/store";

export type TestDB = ReturnType<typeof createTestD1>;

export const HOUR = 3600_000;
export const DAY = 24 * HOUR;

export async function signingKeys(): Promise<{ SIGNING_PRIVATE_KEY: string; SIGNING_PUBLIC_KEY: string }> {
  const k = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]) as CryptoKeyPair;
  const b64 = (b: ArrayBuffer) => Buffer.from(b).toString("base64");
  return {
    SIGNING_PRIVATE_KEY: b64(await crypto.subtle.exportKey("pkcs8", k.privateKey)),
    SIGNING_PUBLIC_KEY: b64(await crypto.subtle.exportKey("spki", k.publicKey))
  };
}

/** Hybrid log key seeds (src/crypto/log-keys.ts): fixed, so tests can pin the public keys. */
export function hybridSeeds(n = 1): { LOG_ED25519_SEED: string; LOG_MLDSA65_SEED: string } {
  return {
    LOG_ED25519_SEED: Buffer.alloc(32, n).toString("base64"),
    LOG_MLDSA65_SEED: Buffer.alloc(32, n + 100).toString("base64")
  };
}

let nonceCounter = 0;

/** Append a log entry with an explicit timestamp, atomically, as production does. */
export async function appendAt(env: any, e: {
  caId: number; checkType: string; target: string; success?: boolean; details: string; checkedAt: Date;
}): Promise<{ treePosition: number; leafHash: string }> {
  const store = createMerkleStore(env);
  const treePosition = await store.size();
  const nonce = (++nonceCounter).toString(16).padStart(32, "0");
  const checkedAt = e.checkedAt.toISOString();
  const success = e.success ?? true;
  const entry = buildEntry({
    caId: e.caId, checkType: e.checkType as any, target: e.target, success, details: e.details,
    checkedAt, nonce, treePosition
  });
  const leafHash = await computeLeafHash(entry.canonical);
  await env.DB.batch([
    env.DB.prepare(`
      INSERT INTO verification_log (ca_id, check_type, target, success, details, checked_at, nonce, leaf_hash, tree_position)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).bind(e.caId, e.checkType, e.target, success ? 1 : 0, entry.details, checkedAt, nonce, leafHash, treePosition),
    ...await appendLeafStatements(env, treePosition, leafHash, checkedAt)
  ]);
  return { treePosition, leafHash };
}

export interface TestCA {
  id: number;
  pem: string;
  fingerprint_sha256: string;
  fingerprint_sha512: string;
  subject: string;
  not_after: string;
  dns: string;   // the DNS name it permits
}

/** Insert a real CA certificate row. */
export async function insertCA(db: TestDB, opts: {
  dns?: string; serial?: string; status?: string; notAfter?: Date;
  /** Name constraints beyond the DNS name (default: no others permitted, all IP addresses excluded) */
  permitted?: Name[]; excluded?: Name[];
  /** An ECDSA P-256 key, which the key policy refuses (as a CA enrolled before it) */
  p256?: boolean;
} = {}): Promise<TestCA> {
  const dns = opts.dns ?? "example.com";
  const pem = await makeCA([{ dns }, ...(opts.permitted ?? [])], opts.excluded ?? [V4_ALL, V6_ALL],
                           { serialNumber: opts.serial ?? "01", p256: opts.p256 });
  const cert = new x509.X509Certificate(pem);
  const hex = async (alg: string) => Buffer.from(await crypto.subtle.digest(alg, cert.rawData)).toString("hex");
  const ca = {
    pem: cert.toString("pem"),
    fingerprint_sha256: await hex("SHA-256"),
    fingerprint_sha512: await hex("SHA-512"),
    subject: cert.subject,
    not_after: (opts.notAfter ?? cert.notAfter).toISOString(),
    dns
  };
  const now = new Date().toISOString();
  const r = db.raw.prepare(`
    INSERT INTO certificate_authorities (
      fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number, not_before, not_after, pem_data,
      name_constraints_dns, name_constraints_ip, verified_at, last_check_at, created_at, status,
      consecutive_failures, successful_verification_count
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '[]', ?, ?, ?, ?, 0, 0)
  `).run(ca.fingerprint_sha512, ca.fingerprint_sha256, ca.subject, cert.issuer, cert.serialNumber,
         cert.notBefore.toISOString(), ca.not_after, ca.pem, JSON.stringify([dns]), now, now, now,
         opts.status ?? "active");
  return { id: Number(r.lastInsertRowid), ...ca };
}

/**
 * A history that makes a CA eligible at `now`: added 10 days ago, 28 successful
 * checks of its DNS name (or `domain`) every 6 hours ending 2 hours ago, promoted 3 days ago.
 */
export async function eligibleHistory(env: any, ca: TestCA, now = new Date(), opts: {
  checks?: number; legacyFingerprint?: boolean; promote?: boolean; lastCheckHoursAgo?: number; addedDaysAgo?: number; domain?: string;
} = {}): Promise<void> {
  const added = new Date(now.getTime() - (opts.addedDaysAgo ?? 10) * DAY);
  const fp = opts.legacyFingerprint ? `${ca.fingerprint_sha256.substring(0, 16)}...` : ca.fingerprint_sha256;
  await appendAt(env, {
    caId: ca.id, checkType: "certificate_added", target: ca.subject, checkedAt: added,
    details: `Certificate added to trust store. Subject: ${ca.subject}, Fingerprint: ${fp}`
  });
  const checks = opts.checks ?? 28;
  const last = now.getTime() - (opts.lastCheckHoursAgo ?? 2) * HOUR;
  for (let i = checks - 1; i >= 0; i--) {
    const at = new Date(last - i * 6 * HOUR);
    if (opts.promote !== false && i === 11) {
      await appendAt(env, { caId: ca.id, checkType: "certificate_promoted", target: ca.subject,
        checkedAt: new Date(at.getTime() - 1000), details: "promoted" });
    }
    await appendAt(env, { caId: ca.id, checkType: "dns", target: opts.domain ?? ca.dns, checkedAt: at, details: "Verified" });
  }
}
