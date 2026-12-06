import "reflect-metadata";
import { describe, it, expect, beforeEach, afterEach, vi } from "vitest";
import { createTestD1 } from "../helpers/d1";
import { insertCA, appendAt } from "../helpers/log";
import { handleFeedRoutes, constraintTouchesDomain, atom, jsonFeed, FEED_ITEMS, Feed } from "../../src/routes/feeds";
import worker from "../../src/index";

let db: ReturnType<typeof createTestD1>;
let env: any;

beforeEach(() => {
  db = createTestD1();
  env = { DB: db };
  for (const m of ["log", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation(() => {});
});
afterEach(() => vi.restoreAllMocks());

async function get(path: string) {
  const res = await handleFeedRoutes(new Request(`https://openauthority.dev${path}`), env, { "Access-Control-Allow-Origin": "*" });
  return res && { status: res.status, type: res.headers.get("Content-Type"), text: await res.text(), headers: res.headers };
}
const event = (caId: number, checkType: string, details: string, minutesAgo: number) =>
  appendAt(env, { caId, checkType, target: "x", details, checkedAt: new Date(Date.now() - minutesAgo * 60_000) });

describe("which CAs a domain's feed follows", () => {
  it("matches constraints that cover the domain, an ancestor, or a name below it", () => {
    for (const [c, yes] of [
      ["example.com", true], [".example.com", true], ["com", true], [".com", true], ["", true],
      ["shop.example.com", true], [".shop.example.com", true], ["EXAMPLE.COM.", true],
      ["example.org", false], ["badexample.com", false], ["ample.com", false], ["com.example", false]
    ] as const) expect(constraintTouchesDomain(c, "example.com"), c).toBe(yes);
  });
});

describe("domain feeds", () => {
  it("lists enrollments and status changes of the CAs that reach the domain, newest first", async () => {
    const mine = await insertCA(db, { dns: "example.com", serial: "01" });
    const sub = await insertCA(db, { dns: "shop.example.com", serial: "02" });
    const other = await insertCA(db, { dns: "example.org", serial: "03" });
    await event(mine.id, "certificate_added", "Certificate added", 30);
    await event(mine.id, "dns", "Verified", 25);   // checks aren't status changes
    await event(other.id, "certificate_added", "Other CA added", 20);
    await event(sub.id, "certificate_added", "Sub CA <added> & \"quoted\"", 10);
    await event(mine.id, "certificate_promoted", "Promoted", 5);

    const r = (await get("/api/feeds/domain/Example.COM.json"))!;
    expect(r.status).toBe(200);
    expect(r.type).toBe("application/feed+json; charset=utf-8");
    expect(r.headers.get("Access-Control-Allow-Origin")).toBe("*");
    const feed = JSON.parse(r.text);
    expect(feed).toMatchObject({
      version: "https://jsonfeed.org/version/1.1",
      title: "OpenAuthority: CAs for example.com",
      feed_url: "https://openauthority.dev/api/feeds/domain/example.com.json"
    });
    expect(feed.items.map((i: any) => i.title)).toEqual([
      `CA ${mine.id} joined the trust store: ${mine.subject}`,
      `CA ${sub.id} enrolled (probationary): ${sub.subject}`,
      `CA ${mine.id} enrolled (probationary): ${mine.subject}`
    ]);
    expect(feed.items[1].content_text).toMatch(/^Sub CA <added> & "quoted"\n\nPermitted names that reach example.com: shop.example.com\n/);
    expect(feed.items[0]).toMatchObject({ id: expect.stringMatching(/^tag:openauthority.dev,2026:log\/\d+$/),
                                          url: `https://openauthority.dev/api/certificate/${mine.id}` });

    const a = (await get("/api/feeds/domain/example.com.atom"))!;
    expect(a.type).toBe("application/atom+xml; charset=utf-8");
    expect(a.text).toMatch(/^<\?xml version="1.0" encoding="utf-8"\?>\n<feed xmlns="http:\/\/www.w3.org\/2005\/Atom">/);
    expect(a.text.match(/<entry>/g)).toHaveLength(3);
    expect(a.text).toContain("Sub CA &lt;added&gt; &amp; &quot;quoted&quot;");
    expect(a.text).toContain('<link rel="self" href="https://openauthority.dev/api/feeds/domain/example.com.atom"/>');
    expect(a.text).toContain(`<updated>${feed.items[0].date_published}</updated>`);
  });

  it("is an empty, valid feed for a domain no CA reaches", async () => {
    await insertCA(db, { dns: "example.org" });
    const feed = JSON.parse((await get("/api/feeds/domain/example.com.json"))!.text);
    expect(feed.items).toEqual([]);
    expect((await get("/api/feeds/domain/example.com.atom"))!.text).toContain("<updated>1970-01-01T00:00:00.000Z</updated>");
  });

  it("caps the number of items", async () => {
    const ca = await insertCA(db, { dns: "example.com" });
    for (let i = 0; i < FEED_ITEMS + 5; i++) await event(ca.id, "constraints_reevaluated", `run ${i}`, 100 - i);
    expect(JSON.parse((await get("/api/feeds/domain/example.com.json"))!.text).items).toHaveLength(FEED_ITEMS);
  });

  it("names unknown event types as they are, and survives unreadable constraints", async () => {
    const ca = await insertCA(db, { dns: "example.com" });
    await event(ca.id, "certificate_added", "added", 1);
    db.raw.prepare("INSERT INTO certificate_authorities (fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number, not_before, not_after, pem_data, name_constraints_dns, name_constraints_ip, verified_at, last_check_at) VALUES ('a','b','CN=Broken','x','1','','','','not json','[]','','')").run();
    db.raw.prepare("INSERT INTO certificate_authorities (fingerprint_sha512, fingerprint_sha256, subject, issuer, serial_number, not_before, not_after, pem_data, name_constraints_dns, name_constraints_ip, verified_at, last_check_at) VALUES ('c','d','CN=Object','x','1','','','','{}','[]','','')").run();
    expect(JSON.parse((await get("/api/feeds/domain/example.com.json"))!.text).items).toHaveLength(1);
  });

  it("rejects names that aren't domains", async () => {
    for (const bad of ["-bad-.example", "%E0%A4%A", "a..b"]) {
      const r = (await get(`/api/feeds/domain/${bad}.json`))!;
      expect(r.status, bad).toBe(400);
      expect(JSON.parse(r.text).error).toMatch(/^Invalid domain/);
    }
  });

  it("uses PUBLIC_API_URL for links", async () => {
    env.PUBLIC_API_URL = "https://oa.example/api/";
    const feed = JSON.parse((await get("/api/feeds/domain/example.com.json"))!.text);
    expect(feed.feed_url).toBe("https://oa.example/api/feeds/domain/example.com.json");
  });
});

describe("trust store feed", () => {
  function release(checkpointId: number, fps: string[], createdAt: string) {
    db.raw.prepare(`INSERT INTO transparency_checkpoints (id, tree_size, root_hash, timestamp, previous_checkpoint_hash, checkpoint_hash)
                    VALUES (?, ?, 'r', ?, ?, ?)`).run(checkpointId, checkpointId, createdAt, `prev-of-h${checkpointId}`, `h${checkpointId}`);
    const r = db.raw.prepare(`INSERT INTO trust_store_releases (checkpoint_id, manifest, manifest_sha256, certificate_count, created_at)
                              VALUES (?, '{}', 'x', ?, ?)`).run(checkpointId, fps.length, createdAt);
    for (const fp of fps) {
      db.raw.prepare("INSERT INTO trust_store_release_certificates (release_id, fingerprint_sha256, evidence) VALUES (?, ?, '{}')")
        .run(r.lastInsertRowid, fp);
    }
  }

  it("lists the CAs each release added and removed, skipping releases without changes", async () => {
    const a = await insertCA(db, { dns: "a.example", serial: "01" });
    const b = await insertCA(db, { dns: "b.example", serial: "02" });
    release(1, [a.fingerprint_sha256], "2026-12-01T00:00:00.000Z");
    release(2, [a.fingerprint_sha256], "2026-12-01T01:00:00.000Z");
    release(3, [a.fingerprint_sha256, b.fingerprint_sha256], "2026-12-01T02:00:00.000Z");
    release(4, [b.fingerprint_sha256, "ff".repeat(32)], "2026-12-01T03:00:00.000Z");

    const r = (await get("/api/feeds/trust-store.json"))!;
    expect(r.status).toBe(200);
    const feed = JSON.parse(r.text);
    expect(feed.items.map((i: any) => i.title)).toEqual([
      "Trust store release for checkpoint 4: 1 added, 1 removed (2 CAs)",
      "Trust store release for checkpoint 3: 1 added (2 CAs)"
    ]);
    expect(feed.items[0].content_text).toBe(`Added: sha256 ${"ff".repeat(32)}\nRemoved: CA ${a.id}: ${a.subject} (sha256 ${a.fingerprint_sha256})`);
    expect(feed.items[1]).toMatchObject({ id: "tag:openauthority.dev,2026:releases/3", date_published: "2026-12-01T02:00:00.000Z" });
    const atomText = (await get("/api/feeds/trust-store.atom"))!.text;
    expect(atomText.match(/<entry>/g)).toHaveLength(2);
    expect(atomText).toContain("<updated>2026-12-01T03:00:00.000Z</updated>");
  });

  it("is an empty feed before any release, or when nothing ever changed", async () => {
    expect(JSON.parse((await get("/api/feeds/trust-store.json"))!.text).items).toEqual([]);
    release(1, ["aa".repeat(32)], "2026-12-01T00:00:00.000Z");
    release(2, ["aa".repeat(32)], "2026-12-01T01:00:00.000Z");
    const t = (await get("/api/feeds/trust-store.atom"))!.text;
    expect(t).not.toContain("<entry>");
    expect(t).toContain("<updated>2026-12-01T01:00:00.000Z</updated>");
  });
});

describe("feed routing and rendering", () => {
  it("answers only its own GET paths", async () => {
    expect(await handleFeedRoutes(new Request("https://x/api/feeds/domain/example.com.atom", { method: "POST" }), env, {})).toBeNull();
    expect(await get("/api/feeds/domain/example.com.rss")).toBeNull();
    expect(await get("/api/feeds/other.json")).toBeNull();
  });

  it("is reachable through the Worker", async () => {
    const res = await worker.fetch(new Request("https://openauthority.dev/api/feeds/trust-store.json"), env);
    expect(res.status).toBe(200);
  });

  it("replaces characters XML can't carry", () => {
    const feed: Feed = { id: "i", title: "t\u0001", description: "d", url: "u", homePage: "h", updated: "x", items: [] };
    expect(atom(feed)).toContain("<title>t�</title>");
    expect(JSON.parse(jsonFeed(feed)).title).toBe("t\u0001");
  });
});
