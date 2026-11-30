import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { sendDiscordNotifications, escapeMarkdown, NotificationEvent } from "../../src/notifications";
import { cachedResponse } from "../../src/utils/edge-cache";
import { errorMessage } from "../../src/utils/errors";

describe("errorMessage", () => {
  it("reads Errors and stringifies anything else", () => {
    expect(errorMessage(new TypeError("bad"))).toBe("bad");
    expect(errorMessage("text")).toBe("text");
    expect(errorMessage(42)).toBe("42");
    expect(errorMessage(undefined)).toBe("undefined");
  });
});

describe("Discord notifications", () => {
  let fetchMock: ReturnType<typeof vi.fn>;
  beforeEach(() => {
    fetchMock = vi.fn(async () => new Response(null, { status: 204 }));
    vi.stubGlobal("fetch", fetchMock);
    vi.spyOn(console, "error").mockImplementation(() => {});
  });
  afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); vi.useRealTimers(); });

  const HOOK = { DISCORD_WEBHOOK_URL: "https://hook" } as any;
  const ev = (o: Partial<NotificationEvent> = {}): NotificationEvent =>
    ({ caId: 1, checkType: "dns", target: "example.com", success: true, details: "Verified", treePosition: 7, ...o });
  const body = (call = 0) => JSON.parse((fetchMock.mock.calls[call] as any)[1].body);
  const embeds = (call = 0) => body(call).embeds;
  const field = (e: any, name: string) => e.fields.find((f: any) => f.name === name)?.value;

  it("does nothing without a webhook, or with nothing to post", async () => {
    await sendDiscordNotifications({} as any, [ev()]);
    await sendDiscordNotifications(HOOK, [ev({ checkType: "external_anchor" })]);
    await sendDiscordNotifications(HOOK, []);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("posts every status change, including reinstatement, re-evaluation and expiry", async () => {
    const types = ["certificate_added", "certificate_promoted", "certificate_revoked", "certificate_reinstated",
                   "constraints_reevaluated", "certificate_expired", "certificate_reenrolled", "certificate_superseded"] as const;
    await sendDiscordNotifications(HOOK, types.map(t => ev({ checkType: t, target: "O=X, CN=Root CA" })));
    expect(embeds().map((e: any) => e.title)).toEqual([
      "🆕 CA submitted (probationary)", "⬆️ CA promoted to active", "🚫 CA revoked", "♻️ CA reinstated",
      "🔁 Constraints corrected: CA back on probation", "⌛ CA expired",
      "🔄 CA re-enrolled (narrower certificate, same key)", "📦 CA superseded by its re-enrolled certificate"
    ]);
    expect(field(embeds()[0], "Certificate")).toBe("Root CA");
  });

  it("labels checks by what was checked and links the CA and the evidence", async () => {
    const hash = "ab".repeat(32);
    await sendDiscordNotifications({ ...HOOK, PUBLIC_API_URL: "https://oa.test/api/" }, [
      ev({ details: `Verified [evidence sha256:${hash}]` }),
      ev({ checkType: "whois", target: "192.0.2.0/24", success: false, details: "no hash in remarks", caId: 2, treePosition: 8 })
    ]);
    const [dns, rdap] = embeds();
    expect(dns.title).toBe("✅ DNS check passed");
    expect(field(dns, "Domain")).toBe("example.com");
    expect(field(dns, "Details")).toBe("Verified");
    expect(field(dns, "Links")).toBe(`[CA 1](https://oa.test/api/certificate/1) · log position 7 · [evidence](https://oa.test/api/evidence/${hash})`);
    expect(rdap.title).toBe("⚠️ RDAP check failed");
    expect(field(rdap, "IP range")).toBe("192.0.2.0/24");
    expect(field(rdap, "Result")).toBe("Failed");
    expect(field(rdap, "Links")).toBe("[CA 2](https://oa.test/api/certificate/2) · log position 8");
  });

  it("escapes Markdown and allows no mentions", async () => {
    await sendDiscordNotifications(HOOK, [ev({ checkType: "certificate_added", target: "CN=[Verify](https://evil.example) @everyone" })]);
    expect(body().allowed_mentions).toEqual({ parse: [] });
    const v = field(embeds()[0], "Certificate");
    expect(v).toBe("\\[Verify\\]\\(https\\://evil.example\\) \\@everyone");
    expect(escapeMarkdown("a*b_c")).toBe("a\\*b\\_c");
  });

  it("titles passed RDAP checks, and shows a subject without a CN as it is", async () => {
    await sendDiscordNotifications(HOOK, [ev({ checkType: "whois", target: "192.0.2.0/24" }),
                                          ev({ checkType: "certificate_added", target: "O=No CN" })]);
    expect(embeds()[0].title).toBe("✅ RDAP check passed");
    expect(field(embeds()[1], "Certificate")).toBe("O=No CN");
  });

  it("never sends an empty or oversized field", async () => {
    await sendDiscordNotifications(HOOK, [ev({ details: "" }), ev({ details: "d".repeat(2000) })]);
    expect(field(embeds()[0], "Details")).toBe("—");
    expect(field(embeds()[1], "Details")).toHaveLength(1024);
  });

  it("can leave out routine successful checks", async () => {
    await sendDiscordNotifications({ ...HOOK, DISCORD_NOTIFY: "changes" },
      [ev(), ev({ success: false }), ev({ checkType: "certificate_revoked" })]);
    expect(embeds().map((e: any) => e.title)).toEqual(["⚠️ DNS check failed", "🚫 CA revoked"]);
  });

  it("batches up to ten embeds per message", async () => {
    await sendDiscordNotifications(HOOK, Array.from({ length: 23 }, (_, i) => ev({ treePosition: i })));
    expect(fetchMock.mock.calls.map((_, i) => embeds(i).length)).toEqual([10, 10, 3]);
  });

  it("waits and retries once when rate limited", async () => {
    vi.useFakeTimers();
    fetchMock
      .mockResolvedValueOnce(new Response(JSON.stringify({ retry_after: 0.5 }), { status: 429 }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    const p = sendDiscordNotifications(HOOK, [ev()]);
    await vi.advanceTimersByTimeAsync(500);
    await p;
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(console.error).not.toHaveBeenCalled();
  });

  it("waits at most 5 seconds, a second by default, and gives up after one retry", async () => {
    vi.useFakeTimers();
    fetchMock.mockImplementation(async () => new Response(JSON.stringify({ retry_after: 60 }), { status: 429 }));
    const p = sendDiscordNotifications(HOOK, [ev()]);
    await vi.advanceTimersByTimeAsync(5000);
    await p;
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(console.error).toHaveBeenCalledWith("Discord notification failed:", expect.objectContaining({ message: "Discord answered HTTP 429" }));

    fetchMock.mockReset();
    fetchMock
      .mockResolvedValueOnce(new Response("not json", { status: 429 }))
      .mockResolvedValueOnce(new Response(null, { status: 204 }));
    const q = sendDiscordNotifications(HOOK, [ev()]);
    await vi.advanceTimersByTimeAsync(1000);
    await q;
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("logs other errors and never throws", async () => {
    fetchMock.mockResolvedValueOnce(new Response("bad", { status: 400 }));
    await expect(sendDiscordNotifications(HOOK, [ev()])).resolves.toBeUndefined();
    expect(console.error).toHaveBeenCalledWith("Discord notification failed:", expect.objectContaining({ message: "Discord answered HTTP 400" }));
    fetchMock.mockRejectedValueOnce(new Error("down"));
    await expect(sendDiscordNotifications(HOOK, [ev()])).resolves.toBeUndefined();
  });

  it("gives up on a webhook that doesn't answer in 5 seconds", async () => {
    vi.useFakeTimers();
    fetchMock.mockImplementation((_u: string, init: RequestInit) => new Promise((_, reject) =>
      init.signal!.addEventListener("abort", () => reject(new Error("aborted")))));
    const p = sendDiscordNotifications(HOOK, [ev()]);
    await vi.advanceTimersByTimeAsync(5000);
    await p;
    expect(console.error).toHaveBeenCalledWith("Discord notification failed:", expect.objectContaining({ message: "aborted" }));
  });
});

describe("edge cache", () => {
  afterEach(() => vi.unstubAllGlobals());

  function fakeCache(opts: { failPut?: boolean } = {}) {
    const store = new Map<string, Response>();
    return {
      store,
      match: vi.fn(async (req: Request) => store.get(req.url)?.clone()),
      put: vi.fn(async (req: Request, res: Response) => {
        if (opts.failPut) throw new Error("quota");
        store.set(req.url, res);
      })
    };
  }

  it("produces every time when there is no cache (Node, tests)", async () => {
    const produce = vi.fn(async () => new Response("x"));
    await cachedResponse("k", 60, produce);
    await cachedResponse("k", 60, produce);
    expect(produce).toHaveBeenCalledTimes(2);
  });

  it("stores successful responses with a TTL and serves hits", async () => {
    const cache = fakeCache();
    vi.stubGlobal("caches", { default: cache });
    const produce = vi.fn(async () => new Response("body", { headers: { "X-A": "1" } }));
    expect(await (await cachedResponse("a b", 120, produce)).text()).toBe("body");
    const hit = await cachedResponse("a b", 120, produce);
    expect(produce).toHaveBeenCalledTimes(1);
    expect(await hit.text()).toBe("body");
    expect(hit.headers.get("Cache-Control")).toBe("public, max-age=120");
    expect(hit.headers.get("X-A")).toBe("1");
    expect([...cache.store.keys()][0]).toBe("https://cache.openauthority.internal/a%20b");
  });

  it("does not cache errors", async () => {
    const cache = fakeCache();
    vi.stubGlobal("caches", { default: cache });
    await cachedResponse("e", 60, async () => new Response("no", { status: 503 }));
    expect(cache.put).not.toHaveBeenCalled();
  });

  it("still answers if storing fails", async () => {
    vi.stubGlobal("caches", { default: fakeCache({ failPut: true }) });
    expect(await (await cachedResponse("f", 60, async () => new Response("ok"))).text()).toBe("ok");
  });
});
