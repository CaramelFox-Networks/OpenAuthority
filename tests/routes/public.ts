import { describe, it, expect, vi } from "vitest";

const latest = vi.fn();
vi.mock("../../src/merkle", () => ({
  createMerkleStore: vi.fn(() => ({ size: vi.fn().mockResolvedValue(12) })),
  getLatestTreeHead: (...a: unknown[]) => latest(...a),
}));

vi.mock("../../src/utils", () => ({
  normalizeHeaders: vi.fn((h) => h),
  validateDomainStrict: vi.fn((domain) => ({
    isValid: domain === "example.com",
  })),
}));

import {
  handleGetPublicKey,
  handleGetTreeHead,
  handlePublicRoutes,
} from "../../src/routes/public";

function env() {
  return {
    SIGNING_PUBLIC_KEY: "PUBKEY",
    DB: {
      batch: async () => [],
      prepare: (sql: string) => ({
        all: async () => ({ results: [] }),
        first: async () => /signatures IS NOT NULL/.test(sql) ? null : ({
          checkpoint_hash: "CHECKPOINT",
        }),
      }),
    },
  } as any;
}

describe("handleGetPublicKey", () => {
  it("returns public key info", async () => {
    const res = await handleGetPublicKey(
      env(),
      {}
    );

    expect(res.status).toBe(200);

    const body = await res.json();

    expect(body.publicKey).toBe("PUBKEY");
    expect(body.algorithm).toBe("ECDSA-P256");
  });
});

describe("handleGetTreeHead", () => {
  it("serves the latest checkpoint's signed head, not a fresh signature", async () => {
    latest.mockResolvedValue({ treeSize: 10, rootHash: "ROOT", signature: "SIG", checkpointId: 7, checkpointHash: "CP" });
    const res = await handleGetTreeHead(env(), {});
    const body = await res.json();
    expect(body).toMatchObject({ treeSize: 10, rootHash: "ROOT", signature: "SIG", checkpointId: 7, currentTreeSize: 12 });
  });

  it("404s before the first checkpoint", async () => {
    latest.mockResolvedValue(null);
    expect((await handleGetTreeHead(env(), {})).status).toBe(404);
  });
});

describe("handlePublicRoutes", () => {
  it("routes public key endpoint", async () => {
    const req = new Request(
      "https://test/api/public-key"
    );

    const res = await handlePublicRoutes(
      req,
      env(),
      {}
    );

    expect(res).not.toBeNull();
  });

  it("routes transparency public key endpoint", async () => {
    const req = new Request(
      "https://test/api/transparency/public-key"
    );

    const res = await handlePublicRoutes(
      req,
      env(),
      {}
    );

    expect(res).not.toBeNull();
  });

  it("routes validate-domain", async () => {
    const req = new Request(
      "https://test/api/validate-domain?domain=example.com"
    );

    const res = await handlePublicRoutes(
      req,
      env(),
      {}
    );

    expect(res).not.toBeNull();

    const body = await res!.json();

    expect(body.isValid).toBe(true);
  });

  it("returns null for unknown route", async () => {
    const req = new Request(
      "https://test/nope"
    );

    const res = await handlePublicRoutes(
      req,
      env(),
      {}
    );

    expect(res).toBeNull();
  });
});