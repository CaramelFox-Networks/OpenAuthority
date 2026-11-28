import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { sendDiscordNotification } from "../../src/notifications";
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
  });
  afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

  const sent = () => JSON.parse((fetchMock.mock.calls[0] as any)[1].body).embeds[0];

  it("does nothing without a webhook", async () => {
    await sendDiscordNotification({} as any, "dns", "CN=A", true, "ok");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("skips events that aren't posted", async () => {
    await sendDiscordNotification({ DISCORD_WEBHOOK_URL: "https://hook" } as any, "certificate_expired", "CN=A", false, "x");
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("posts an embed with the CN, status and truncated details", async () => {
    await sendDiscordNotification({ DISCORD_WEBHOOK_URL: "https://hook" } as any, "certificate_added", "O=X, CN=Root CA", true, "d".repeat(2000));
    expect(fetchMock).toHaveBeenCalledWith("https://hook", expect.objectContaining({ method: "POST" }));
    const e = sent();
    expect(e.title).toBe("🆕 Certificate Created");
    expect(e.fields[0].value).toBe("Root CA");
    expect(e.fields[1].value).toBe("Success");
    expect(e.fields[2].value).toHaveLength(1024);
  });

  it("marks failed checks and handles subjects without a CN", async () => {
    await sendDiscordNotification({ DISCORD_WEBHOOK_URL: "https://hook" } as any, "whois", "", false, "no match");
    const e = sent();
    expect(e.title).toBe("⚠️ WHOIS Validation");
    expect(e.fields[0].value).toBe("N/A");
    expect(e.fields[1].value).toBe("Failed");
  });

  it("never throws if the webhook is down", async () => {
    fetchMock.mockRejectedValue(new Error("down"));
    vi.spyOn(console, "error").mockImplementation(() => {});
    await expect(sendDiscordNotification({ DISCORD_WEBHOOK_URL: "https://hook" } as any, "dns", "CN=A", true, "ok"))
      .resolves.toBeUndefined();
    expect(console.error).toHaveBeenCalled();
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
