import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { appendAt, insertCA, signingKeys, HOUR } from "../helpers/log";
import { recordStep, cronStatus, checkCheckpointFreshness, CHECKPOINT_STALE_HOURS } from "../../src/jobs/cron-status";
import { runCron } from "../../src/jobs/cron";
import { createCheckpoint } from "../../src/merkle/checkpoints";
import { sendCronAlert } from "../../src/notifications";
import worker from "../../src/index";

let db: ReturnType<typeof createTestD1>;
let env: any;
let posts: any[];

beforeEach(async () => {
  db = createTestD1();
  env = { DB: db, DISCORD_WEBHOOK_URL: "https://hook", ...(await signingKeys()) };
  posts = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string, init?: RequestInit) => {
    if (url === "https://hook") { posts.push(JSON.parse(String(init!.body)).embeds[0]); return new Response(null, { status: 204 }); }
    throw new Error("network disabled in tests");
  }));
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
});
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const row = (step: string) => db.raw.prepare("SELECT * FROM cron_status WHERE step = ?").get(step) as any;

describe("cron step status", () => {
  it("records success, counts failures, and alerts only on a change", async () => {
    await recordStep(env, "validate");
    expect(row("validate")).toMatchObject({ consecutive_failures: 0, last_error: null });
    expect(row("validate").last_success_at).toBe(row("validate").last_run_at);
    expect(posts).toHaveLength(0);

    await recordStep(env, "validate", new Error("RDAP <@everyone> down"));
    await recordStep(env, "validate", new Error("still down"));
    const failing = row("validate");
    expect(failing).toMatchObject({ consecutive_failures: 2, last_error: "still down" });
    expect(failing.last_success_at).not.toBe(failing.last_run_at);
    expect(posts.map(p => p.title)).toEqual(["🛠️ Cron step failing: validate"]);
    expect(posts[0].description).toContain("RDAP \\<\\@everyone\\> down");

    await recordStep(env, "validate");
    expect(row("validate")).toMatchObject({ consecutive_failures: 0, last_error: "still down" });   // kept for diagnosis
    expect(posts[1]).toMatchObject({ title: "✅ Cron step recovered: validate", description: "Succeeded again after 2 failed run(s)." });
    expect((await cronStatus(env)).map(s => s.step)).toEqual(["validate"]);
  });

  it("never throws, even when the database is down", async () => {
    const down = { DB: { prepare: () => { throw new Error("db down"); }, batch: async () => { throw new Error("db down"); } } } as any;
    await expect(recordStep(down, "x", new Error("e"))).resolves.toBeUndefined();
    expect(console.error).toHaveBeenCalledWith('Could not record the status of cron step "x":', expect.any(Error));
  });

  it("posts nothing without a webhook, and survives Discord being down", async () => {
    await sendCronAlert({ DB: db } as any, "x", "failed", "e");
    expect(fetch).not.toHaveBeenCalled();
    vi.mocked(fetch).mockResolvedValueOnce(new Response("bad", { status: 400 }));
    await expect(sendCronAlert(env, "x", "failed", "e")).resolves.toBeUndefined();
    expect(console.error).toHaveBeenCalledWith("Discord notification failed:", expect.any(Error));
  });

  it("every cron run records each step", async () => {
    await runCron(env);
    const steps = (await cronStatus(env)).map(s => s.step);
    expect(steps).toEqual(expect.arrayContaining(["validate", "checkpoint", "retry anchors", "checkpoint freshness"]));
    expect(steps).toHaveLength(11);
  });
});

describe("checkpoint freshness", () => {
  beforeEach(async () => { await insertCA(db); });
  const entry = (at: Date) => appendAt(env, { caId: 1, checkType: "dns", target: "example.com", checkedAt: at, details: "Verified" });

  it("passes on an empty log and when every entry is checkpointed", async () => {
    await expect(checkCheckpointFreshness(env)).resolves.toBeUndefined();
    await entry(new Date(Date.now() - 10 * HOUR));
    await createCheckpoint(env);
    await expect(checkCheckpointFreshness(env)).resolves.toBeUndefined();
  });

  it(`fails when an entry has waited more than ${CHECKPOINT_STALE_HOURS} hours`, async () => {
    const now = new Date();
    await entry(new Date(now.getTime() - (CHECKPOINT_STALE_HOURS - 0.5) * HOUR));
    await checkCheckpointFreshness(env, now);
    await expect(checkCheckpointFreshness(env, new Date(now.getTime() + HOUR)))
      .rejects.toThrow(`log entries have waited ${(CHECKPOINT_STALE_HOURS + 0.5).toFixed(1)} hours for a checkpoint`);
  });
});

describe("/api/health", () => {
  const health = async (e = env) => {
    const res = await worker.fetch(new Request("https://x/api/health"), e);
    return { status: res.status, body: await res.json() as any };
  };

  it("lists each step without its error, and is degraded while one fails", async () => {
    expect((await health()).body).toMatchObject({ status: "ok", cron: [] });
    await recordStep(env, "checkpoint", new Error("secret internals"));
    await recordStep(env, "validate");
    const { status, body } = await health();
    expect(status).toBe(200);
    expect(body.status).toBe("degraded");
    expect(body.cron).toEqual([
      { step: "checkpoint", lastRunAt: expect.any(String), lastSuccessAt: null, consecutiveFailures: 1 },
      { step: "validate", lastRunAt: expect.any(String), lastSuccessAt: expect.any(String), consecutiveFailures: 0 }
    ]);
    expect(JSON.stringify(body)).not.toContain("secret internals");
  });

  it("is degraded when the database is unavailable", async () => {
    const down = { DB: { prepare: () => { throw new Error("db down"); }, batch: async () => { throw new Error("db down"); } } } as any;
    expect((await health(down)).body).toMatchObject({ status: "degraded", cron: "unavailable" });
  });
});
