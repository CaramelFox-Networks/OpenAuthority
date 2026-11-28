import { describe, it, expect, vi, afterEach } from "vitest";
import { verifyWHOIS, verifyDNSTXT } from "../src/verification";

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
    expect(calls[0]).toMatch(/\/ip\/1\.0\.0\.0\/8$/);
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

/** Build a DNS response to `query` containing the given TXT answers. */
function dnsResponse(query: Uint8Array, txts: string[]): Uint8Array {
  const out: number[] = [];
  out.push(query[0], query[1]);          // ID
  out.push(0x81, 0x80);                  // QR=1, RD, RA, RCODE=0
  out.push(0x00, 0x01);                  // QDCOUNT
  out.push(0x00, txts.length);           // ANCOUNT
  out.push(0, 0, 0, 0);                  // NSCOUNT, ARCOUNT
  out.push(...query.slice(12));          // question section

  for (const txt of txts) {
    const bytes = new TextEncoder().encode(txt);
    out.push(0xc0, 0x0c);                // name: pointer to question
    out.push(0x00, 0x10, 0x00, 0x01);    // TYPE=TXT, CLASS=IN
    out.push(0, 0, 0, 60);               // TTL
    const rdlen = bytes.length + 1;
    out.push((rdlen >> 8) & 0xff, rdlen & 0xff);
    out.push(bytes.length, ...bytes);
  }
  return new Uint8Array(out);
}

/** Per-resolver behaviour, keyed by a substring of its URL. */
function stubResolvers(behaviour: Record<string, string[] | "error">) {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    const key = Object.keys(behaviour).find(k => String(url).includes(k));
    const b = key ? behaviour[key] : "error";
    if (b === "error") return new Response("fail", { status: 500 });
    return new Response(dnsResponse(decodeQuery(String(url)), b), { status: 200 });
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
