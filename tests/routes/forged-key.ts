import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, eligibleHistory, signingKeys } from "../helpers/log";
import { makeCA, makeCertWithForeignSignature, V4_ALL, V6_ALL } from "../helpers/certs";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { verifyDNSTXT, verifyWHOIS } from "../../src/verification";
import worker from "../../src/index";

vi.mock("../../src/verification", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/verification")>();
  return { ...real, verifyDNSTXT: vi.fn(), verifyWHOIS: vi.fn() };
});

// Someone who knows a CA's public key (it is in every chain the CA serves) but
// not its private key, and who controls DNS for some name, must not be able to
// replace that CA or block it from enrolling.

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, ...(await signingKeys()) };
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
  // The attacker passes every DNS and RDAP check
  vi.mocked(verifyDNSTXT).mockReset().mockImplementation(async (d: string) => ({ success: true, domain: d, resolverResults: [] }) as any);
  vi.mocked(verifyWHOIS).mockReset().mockImplementation(async (r: string) => ({ success: true, ip: r }) as any);
});
afterEach(() => { vi.restoreAllMocks(); });

async function post(path: string, pem: string, fields: Record<string, string> = {}) {
  const form = new FormData();
  form.append("certificate", new File([pem], "ca.pem"));
  for (const [k, v] of Object.entries(fields)) form.append(k, v);
  const res = await worker.fetch(new Request(`https://x${path}`, { method: "POST", body: form,
    headers: { "CF-Connecting-IP": "192.0.2.9" } }), env);
  return { status: res.status, body: await res.json() as any };
}
const ca = (id: number) => db.raw.prepare("SELECT * FROM certificate_authorities WHERE id = ?").get(id) as any;
const count = () => (db.raw.prepare("SELECT COUNT(*) AS n FROM certificate_authorities").get() as any).n;

describe("certificates signed without the CA's private key", () => {
  it("can't evict an active CA through /api/upload or /api/reenroll", async () => {
    const victim = await insertCA(db, { dns: "example.com" });
    await eligibleHistory(env, victim);
    await createCheckpoint(env);
    const forged = await makeCertWithForeignSignature(victim.pem, [{ dns: "sub.example.com" }], [V4_ALL, V6_ALL],
      { subject: "CN=Attacker" });

    for (const r of [await post("/api/upload", forged), await post("/api/reenroll", forged, { ca_id: String(victim.id) })]) {
      expect(r.status).toBe(400);
      expect(r.body.error).toMatch(/self-signature does not verify/);
    }
    expect(ca(victim.id)).toMatchObject({ status: "active", superseded_by: null });
    expect(count()).toBe(1);
  });

  it("can't squat a key so its real owner can't enroll", async () => {
    const real = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL]);
    const squat = await makeCertWithForeignSignature(real, [{ dns: "attacker.example" }], [V4_ALL, V6_ALL],
      { subject: "CN=Attacker" });

    const attempt = await post("/api/upload", squat);
    expect(attempt.status).toBe(400);
    expect(count()).toBe(0);

    const owner = await post("/api/upload", real);
    expect(owner.status).toBe(201);
    expect(owner.body.reenrolled).toBeUndefined();
  });

  it("is refused by the upload pre-check too", async () => {
    const real = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL]);
    const forged = await makeCertWithForeignSignature(real, [{ dns: "example.com" }], [V4_ALL, V6_ALL]);
    const form = new FormData();
    form.append("certificate", new File([forged], "ca.pem"));
    const res = await worker.fetch(new Request("https://x/api/precheck", { method: "POST", body: form,
      headers: { "CF-Connecting-IP": "192.0.2.9" } }), env);
    expect(JSON.stringify(await res.json())).toMatch(/self-signature does not verify/);
  });
});
