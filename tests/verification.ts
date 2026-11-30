import { describe, it, expect, vi, afterEach } from "vitest";
import { verifyWHOIS, verifyDNSTXT, buildDNSQuery } from "../src/verification";

const HASH = "ab".repeat(64); // 128 hex chars, like a SHA-512 fingerprint
const TXT = `openauthority-ca-sha512=${HASH}`;

afterEach(() => {
  vi.unstubAllGlobals();
});

// ------------------------------------------------------------------
// RDAP / IP range verification
// ------------------------------------------------------------------

function rdapNetwork(overrides: Record<string, unknown> = {}) {
  return {
    objectClassName: "ip network",
    handle: "NET-1-0-0-0-1",
    startAddress: "1.0.0.0",
    endAddress: "1.255.255.255",
    ipVersion: "v4",
    remarks: [{ description: [TXT] }],
    ...overrides
  };
}

function stubRDAP(body: unknown) {
  const calls: string[] = [];
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    calls.push(String(url));
    return new Response(JSON.stringify(body), { status: 200 });
  }));
  return calls;
}

describe("verifyWHOIS (RDAP)", () => {
  it("succeeds when the network covers the whole range and its remarks hold the hash", async () => {
    const calls = stubRDAP(rdapNetwork());
    const result = await verifyWHOIS("1.0.0.0/8", HASH);

    expect(result.success).toBe(true);
    expect(result.ip).toBe("1.0.0.0/8");
    expect(result.rdapProof?.matchLocation).toBe("remarks");
    // Queries by CIDR (RFC 9082), not just the first address
    expect(calls.at(-1)).toMatch(/\/ip\/1\.0\.0\.0\/8$/);
  });

  it("rejects a smaller registration vouching for a larger constraint", async () => {
    // Attacker holds 1.0.0.0/24 and the cert constrains to 1.0.0.0/8
    stubRDAP(rdapNetwork({ startAddress: "1.0.0.0", endAddress: "1.0.0.255" }));
    const result = await verifyWHOIS("1.0.0.0/8", HASH);

    expect(result.success).toBe(false);
    expect(result.error).toMatch(/does not cover the entire constrained range/);
  });

  it("rejects a network that does not start at the range", async () => {
    stubRDAP(rdapNetwork({ startAddress: "1.0.1.0", endAddress: "1.255.255.255" }));
    expect((await verifyWHOIS("1.0.0.0/8", HASH)).success).toBe(false);
  });

  it("rejects a hash that only appears in server notices", async () => {
    stubRDAP(rdapNetwork({ remarks: [], notices: [{ description: [TXT] }] }));
    expect((await verifyWHOIS("1.0.0.0/8", HASH)).success).toBe(false);
  });

  it("rejects a hash that only appears inside a nested entity", async () => {
    stubRDAP(rdapNetwork({
      remarks: [],
      entities: [{ objectClassName: "entity", remarks: [{ description: [TXT] }] }]
    }));
    expect((await verifyWHOIS("1.0.0.0/8", HASH)).success).toBe(false);
  });

  it("rejects responses that are not ip network objects", async () => {
    stubRDAP({ ...rdapNetwork(), objectClassName: "entity" });
    expect((await verifyWHOIS("1.0.0.0/8", HASH)).success).toBe(false);
  });

  it("rejects an IPv4 network for an IPv6 constraint", async () => {
    stubRDAP(rdapNetwork({ startAddress: "0.0.0.0", endAddress: "255.255.255.255" }));
    expect((await verifyWHOIS("2001:db8::/32", HASH)).success).toBe(false);
  });

  it("verifies IPv6 ranges", async () => {
    stubRDAP(rdapNetwork({
      startAddress: "2001:db8::",
      endAddress: "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
      ipVersion: "v6"
    }));
    expect((await verifyWHOIS("2001:db8::/32", HASH)).success).toBe(true);
  });

  it("rejects invalid ranges without querying RDAP", async () => {
    const calls = stubRDAP(rdapNetwork());
    const result = await verifyWHOIS("1.0.0.0/99", HASH);
    expect(result.success).toBe(false);
    expect(calls).toHaveLength(0);
  });
});

// ------------------------------------------------------------------
// DNS multi-resolver agreement
// ------------------------------------------------------------------

function decodeQuery(url: string): Uint8Array {
  const b64 = new URL(url).searchParams.get("dns")!
    .replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  return Uint8Array.from(atob(padded), c => c.charCodeAt(0));
}

/** The question section of a query: QNAME then QTYPE/QCLASS. */
function questionOf(query: Uint8Array): Uint8Array {
  let i = 12;
  while (query[i] !== 0) i += query[i] + 1;
  return query.slice(12, i + 1 + 4);
}

/** Build a DNS response to `query` containing the given TXT answers. */
function dnsResponse(query: Uint8Array, txts: string[], opts: { ad?: boolean; rrsigs?: number } = {}): Uint8Array {
  const out: number[] = [];
  out.push(query[0], query[1]);          // ID
  out.push(0x81, opts.ad ? 0xa0 : 0x80); // QR=1, RD, RA, (AD), RCODE=0
  out.push(0x00, 0x01);                  // QDCOUNT
  out.push(0x00, txts.length + (opts.rrsigs ?? 0)); // ANCOUNT
  out.push(0, 0, 0, 0);                  // NSCOUNT, ARCOUNT
  out.push(...questionOf(query));        // question section only

  for (const txt of txts) {
    const bytes = new TextEncoder().encode(txt);
    out.push(0xc0, 0x0c);                // name: pointer to question
    out.push(0x00, 0x10, 0x00, 0x01);    // TYPE=TXT, CLASS=IN
    out.push(0, 0, 0, 60);               // TTL
    const rdlen = bytes.length + 1;
    out.push((rdlen >> 8) & 0xff, rdlen & 0xff);
    out.push(bytes.length, ...bytes);
  }
  for (let i = 0; i < (opts.rrsigs ?? 0); i++) {
    out.push(0xc0, 0x0c, 0x00, 0x2e, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 1, 2, 3, 4); // a stub RRSIG
  }
  return new Uint8Array(out);
}

/** Per-resolver behaviour, keyed by a substring of its URL. */
function stubResolvers(behaviour: Record<string, string[] | "error">, opts: { ad?: boolean; rrsigs?: number } = {}) {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    const key = Object.keys(behaviour).find(k => String(url).includes(k));
    const b = key ? behaviour[key] : "error";
    if (b === "error") return new Response("fail", { status: 500 });
    return new Response(dnsResponse(decodeQuery(String(url)), b, opts), { status: 200 });
  }));
}

describe("verifyDNSTXT resolver agreement", () => {
  it("does not let one resolver satisfy quorum by repeating a record", async () => {
    stubResolvers({
      "cloudflare-dns.com": [TXT, TXT],  // one (malicious) resolver, duplicated answer
      "dns.google": [],                  // honest resolver: no record
      "quad9": "error",
      "caramelfox": "error"
    });
    const result = await verifyDNSTXT("example.com", HASH);
    expect(result.success).toBe(false);
  });

  it("succeeds when two distinct resolvers agree", async () => {
    stubResolvers({
      "cloudflare-dns.com": [TXT],
      "dns.google": [TXT],
      "quad9": "error",
      "caramelfox": "error"
    });
    const result = await verifyDNSTXT("example.com", HASH);
    expect(result.success).toBe(true);
  });

  it("never counts the operator's own resolver (a witness) toward agreement", async () => {
    stubResolvers({
      "cloudflare-dns.com": [TXT],
      "dns.google": [],
      "quad9": [],
      "caramelfox": [TXT]           // agrees with Cloudflare, but doesn't vote
    });
    const r = await verifyDNSTXT("example.com", HASH);
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/across 3 independent resolvers/);
    expect(r.resolverResults!.filter(x => x.witness).map(x => x.resolver)).toEqual(["CaramelFox", "CaramelFox"]);
  });

  it("needs two independent resolvers answering, whatever the witness says", async () => {
    stubResolvers({ "cloudflare-dns.com": [TXT], "dns.google": "error", "quad9": "error", "caramelfox": [TXT] });
    const r = await verifyDNSTXT("example.com", HASH);
    expect(r.error).toBe("Insufficient independent resolver responses: 1/2 required");
    expect(r.resolverResults!.find(x => x.resolver === "CaramelFox")).toMatchObject({ success: true, witness: true });
  });

  it("marks a failed witness response as a witness too", async () => {
    stubResolvers({ "cloudflare-dns.com": [TXT], "dns.google": [TXT], "quad9": [TXT], "caramelfox": "error" });
    const r = await verifyDNSTXT("example.com", HASH);
    expect(r.success).toBe(true);
    expect(r.resolverResults!.find(x => x.resolver === "CaramelFox")).toMatchObject({ success: false, witness: true });
  });

  it("fails when only one resolver has the record", async () => {
    stubResolvers({
      "cloudflare-dns.com": [TXT],
      "dns.google": [],
      "quad9": [],
      "caramelfox": []
    });
    expect((await verifyDNSTXT("example.com", HASH)).success).toBe(false);
  });
});

describe("DNS evidence", () => {
  it("queries with EDNS0, the DO bit and the AD bit", () => {
    const { query } = buildDNSQuery("example.com", 16);
    expect(query[3] & 0x20).toBe(0x20);           // AD requested
    expect((query[10] << 8) | query[11]).toBe(1); // ARCOUNT = 1 (OPT)
    const opt = query.slice(query.length - 11);
    expect([...opt]).toEqual([0, 0x00, 0x29, 0x10, 0x00, 0, 0, 0x80, 0, 0, 0]);
  });

  it("returns every resolver's raw response, query and DNSSEC flags", async () => {
    stubResolvers({ "cloudflare-dns.com": [TXT], "dns.google": [TXT], "quad9": "error", "caramelfox": [] },
      { ad: true, rrsigs: 1 });
    const r = await verifyDNSTXT("example.com", HASH);
    expect(r.error).toMatch(/^DNSSEC validation failed/);    // the stub RRSIGs don't validate
    const ok = r.resolverResults!.filter(x => x.success);
    expect(ok).toHaveLength(3);
    for (const x of ok) {
      expect(x.query).toBe("_openauthority.example.com");
      expect(x.url).toMatch(/\?dns=/);
      expect(x.authenticated).toBe(true);
      expect(x.signatures).toBe(1);
      // The stored response is exactly the wire message received
      const raw = Uint8Array.from(atob(x.response!), c => c.charCodeAt(0));
      expect((raw[0] << 8) | raw[1]).toBe((decodeQuery(x.url!)[0] << 8) | decodeQuery(x.url!)[1]);
    }
    expect(r.resolverResults!.find(x => !x.success)!.error).toBeTruthy();
  });

  it("keeps the responses of both queries when falling back to the apex", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      const q = decodeQuery(String(url));
      const apex = !new TextDecoder().decode(q).includes("_openauthority");
      return new Response(dnsResponse(q, apex ? [TXT] : []), { status: 200 });
    }));
    const r = await verifyDNSTXT("example.com", HASH);
    expect(r.success).toBe(true);
    expect(new Set(r.resolverResults!.map(x => x.query))).toEqual(new Set(["_openauthority.example.com", "example.com"]));
  });
});
