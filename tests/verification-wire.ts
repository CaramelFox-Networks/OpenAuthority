import { describe, it, expect, vi, afterEach, beforeEach } from "vitest";
import { verifyDNSTXT, verifyWHOIS, clearRdapBootstrapCache, extractBaseDomain, buildDNSQuery, dnssecChainNames, captureDnssecChain } from "../src/verification";
import { DNS_RETRY, isRetryableDNSError, querySingleResolver } from "../src/verification/doh";
import { dnsEvidence } from "../src/services/evidence";

// The DNS wire-format parser and the DoH / RDAP transport, through the public
// verifiers, with every resolver answering the same crafted bytes.

const HASH = "ab".repeat(64);
const TXT = `openauthority-ca-sha512=${HASH}`;

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); vi.useRealTimers(); clearRdapBootstrapCache(); });
// No real waiting between retries; the delays asked for are checked where they matter
beforeEach(() => { vi.spyOn(DNS_RETRY, "sleep").mockResolvedValue(undefined); });

function decodeQuery(url: string): Uint8Array {
  const b64 = new URL(url).searchParams.get("dns")!.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)), c => c.charCodeAt(0));
}
function question(q: Uint8Array): number[] {
  let i = 12;
  while (q[i] !== 0) i += q[i] + 1;
  return [...q.slice(12, i + 5)];
}
const u16 = (n: number) => [(n >> 8) & 0xff, n & 0xff];

interface Packet {
  id?: number; flags?: number; qd?: number; an?: number;
  questions?: number[]; answers?: number[];
}
/** A response to `q`; by default a valid one with one TXT answer. */
function packet(q: Uint8Array, p: Packet = {}): Uint8Array {
  const txt = new TextEncoder().encode(TXT);
  const answer = [0xc0, 0x0c, ...u16(16), ...u16(1), 0, 0, 0, 60, ...u16(txt.length + 1), txt.length, ...txt];
  return new Uint8Array([
    ...u16(p.id ?? ((q[0] << 8) | q[1])),
    ...u16(p.flags ?? 0x8180),
    ...u16(p.qd ?? 1), ...u16(p.an ?? 1), 0, 0, 0, 0,
    ...(p.questions ?? question(q)),
    ...(p.answers ?? answer)
  ]);
}

/** Every resolver answers with `build(query)`; returns the per-resolver errors. */
async function resolve(build: (q: Uint8Array) => Uint8Array | Response) {
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    const out = build(decodeQuery(String(url)));
    return out instanceof Response ? out : new Response(out as BlobPart);
  }));
  vi.spyOn(console, "log").mockImplementation(() => {});
  vi.spyOn(console, "warn").mockImplementation(() => {});
  return verifyDNSTXT("example.com", HASH);
}
const errors = (r: Awaited<ReturnType<typeof verifyDNSTXT>>) => [...new Set(r.resolverResults!.map(x => x.error))];

describe("DNS response parsing", () => {
  it("accepts a well-formed answer", async () => {
    const r = await resolve(q => packet(q));
    expect(r.success).toBe(true);
  });

  it("accepts NXDOMAIN as 'no records'", async () => {
    const r = await resolve(q => packet(q, { flags: 0x8183, an: 0, answers: [] }));
    expect(r.success).toBe(false);
    expect(r.error).toMatch(/^No matching TXT record found across 3 independent resolvers/);
  });

  it("warns on truncated (TC) responses but still reads them", async () => {
    const r = await resolve(q => packet(q, { flags: 0x8380 }));
    expect(r.success).toBe(true);
    expect(console.warn).toHaveBeenCalledWith(expect.stringMatching(/TC/));
  });

  it("ignores empty TXT strings and other record types", async () => {
    const empty = [0xc0, 0x0c, ...u16(16), ...u16(1), 0, 0, 0, 60, ...u16(1), 0];
    const a = [0xc0, 0x0c, ...u16(1), ...u16(1), 0, 0, 0, 60, ...u16(4), 1, 2, 3, 4];
    const r = await resolve(q => packet(q, { an: 2, answers: [...empty, ...a] }));
    expect(r.success).toBe(false);
    expect(r.resolverResults![0].records).toEqual([]);
  });

  it("joins multi-string TXT records", async () => {
    const [a, b] = [TXT.slice(0, 100), TXT.slice(100)].map(s => new TextEncoder().encode(s));
    const rd = [a.length, ...a, b.length, ...b];
    const r = await resolve(q => packet(q, { answers: [0xc0, 0x0c, ...u16(16), ...u16(1), 0, 0, 0, 60, ...u16(rd.length), ...rd] }));
    expect(r.success).toBe(true);
  });

  const malformed: Array<[string, (q: Uint8Array) => Uint8Array, RegExp]> = [
    ["oversized packets", _q => new Uint8Array(4097), /exceeds maximum of 4096/],
    ["packets shorter than a header", _q => new Uint8Array(11), /too short/],
    ["a wrong transaction id", q => packet(q, { id: ((q[0] << 8) | q[1]) ^ 1 }), /transaction ID mismatch/],
    ["queries instead of responses", q => packet(q, { flags: 0x0100 }), /QR=1/],
    ["non-QUERY opcodes", q => packet(q, { flags: 0x8980 }), /opcode: 1/],
    ["SERVFAIL, after retrying", q => packet(q, { flags: 0x8182 }), /RCODE: 2 \(after 3 attempts\)/],
    ["REFUSED, without retrying", q => packet(q, { flags: 0x8185 }), /^DNS server returned error RCODE: 5$/],
    ["too many questions", q => packet(q, { qd: 5 }), /5 questions/],
    ["too many answers", q => packet(q, { an: 65 }), /65 answers/],
    ["names cut off mid-label", q => packet(q, { questions: [5, 0x61, 0x62], answers: [] }), /name label data/],
    ["names with no terminator", q => packet(q, { questions: [1, 0x61], answers: [] }), /question QTYPE\/QCLASS/],
    ["a truncated compression pointer", q => packet(q, { answers: [0xc0] }), /compression pointer/],
    ["labels over 63 bytes", q => packet(q, { questions: [64, ...new Array(64).fill(0x61), 0, 0, 16, 0, 1], answers: [] }), /label length 64/],
    ["names over 255 bytes", q => packet(q, {
      questions: [...Array.from({ length: 4 }, () => [63, ...new Array(63).fill(0x61)]).flat(), 0, 0, 16, 0, 1], answers: []
    }), /Name length 256/],
    ["truncated record headers", q => packet(q, { answers: [0xc0, 0x0c, 0, 16] }), /resource record header/],
    ["RDATA past the end", q => packet(q, { answers: [0xc0, 0x0c, ...u16(16), ...u16(1), 0, 0, 0, 60, ...u16(50), 1] }), /resource record RDATA/],
    ["TXT strings past their RDATA", q => packet(q, { answers: [0xc0, 0x0c, ...u16(16), ...u16(1), 0, 0, 0, 60, ...u16(2), 5, 0x61] }), /exceeds remaining RDATA/],
  ];
  for (const [name, build, error] of malformed) {
    it(`rejects ${name}`, async () => {
      const r = await resolve(build);
      expect(r.success).toBe(false);
      expect(r.error).toMatch(/^Insufficient independent resolver responses: 0\/2/);
      for (const e of errors(r)) expect(e).toMatch(error);
    });
  }
});

describe("DoH transport", () => {
  it("reports HTTP errors and thrown non-errors per resolver", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (String(url).includes("cloudflare")) return new Response("no", { status: 502 });
      if (String(url).includes("google")) return new Response("no", { status: 404 });
      throw "plain string";
    }));
    vi.spyOn(console, "log").mockImplementation(() => {});
    const r = await verifyDNSTXT("example.com", HASH);
    // 5xx is retried; 404 and a thrown non-error are not
    expect(errors(r).sort()).toEqual(["HTTP 404", "HTTP 502 (after 3 attempts)", "plain string"]);
    expect(r.resolverResults!.find(x => x.resolver === "Cloudflare")!.attempts).toBe(3);
    expect(r.resolverResults!.find(x => x.resolver === "Google")!.attempts).toBeUndefined();
  });

  it("gives up on a resolver that doesn't answer in time", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("fetch", vi.fn((_url: string, init: RequestInit) => new Promise((_, reject) => {
      init.signal!.addEventListener("abort", () => reject(new Error("aborted")));
    })));
    vi.spyOn(console, "log").mockImplementation(() => {});
    const pending = verifyDNSTXT("example.com", HASH);
    await vi.advanceTimersByTimeAsync(10000);    // 5 seconds for each of the two names
    const r = await pending;
    expect(errors(r)).toEqual(["aborted"]);
  });

  it("returns a failure rather than throwing if anything unexpected goes wrong", async () => {
    vi.spyOn(console, "log").mockImplementation(() => { throw new TypeError("boom"); });
    const r = await verifyDNSTXT("example.com", HASH);
    expect(r).toMatchObject({ success: false, error: "DNS query failed: boom", resolverResults: [] });
    vi.mocked(console.log).mockImplementation(() => { throw "odd"; });
    expect((await verifyDNSTXT("example.com", HASH)).error).toBe("DNS query failed: odd");
  });
});

describe("the label's lookup", () => {
  it("does not keep the apex from being looked up when it fails", async () => {
    const r = await resolve(q => {
      if (question(q)[1] === "_".charCodeAt(0)) throw new Error("reset");
      return packet(q);
    });
    expect(r.success).toBe(true);
  });
});

describe("record matching", () => {
  it("ignores agreed records that aren't OpenAuthority records", async () => {
    const spf = new TextEncoder().encode("v=spf1 -all");
    const r = await resolve(q => packet(q, { answers: [0xc0, 0x0c, ...u16(16), ...u16(1), 0, 0, 0, 60, ...u16(spf.length + 1), spf.length, ...spf] }));
    expect(r.success).toBe(false);
    expect(r.resolverResults![0].records).toEqual(["v=spf1 -all"]);
  });
});

describe("DNSSEC chain capture", () => {
  const rrsig = [0xc0, 0x0c, ...u16(46), ...u16(1), 0, 0, 0, 60, ...u16(4), 1, 2, 3, 4];
  const txtAnswer = (_q: Uint8Array) => {
    const t = new TextEncoder().encode(TXT);
    return [0xc0, 0x0c, ...u16(16), ...u16(1), 0, 0, 0, 60, ...u16(t.length + 1), t.length, ...t];
  };
  const qtype = (q: Uint8Array) => { const qs = question(q); return (qs[qs.length - 4] << 8) | qs[qs.length - 3]; };
  const qname = (q: Uint8Array) => {
    const out: string[] = [];
    for (let i = 12; q[i] !== 0; i += q[i] + 1) out.push(new TextDecoder().decode(q.slice(i + 1, i + 1 + q[i])));
    return out.join(".") || ".";
  };

  it("lists every name from the query up to the root", () => {
    expect(dnssecChainNames("_openauthority.example.com")).toEqual(["_openauthority.example.com", "example.com", "com", "."]);
    expect(dnssecChainNames("example.com.")).toEqual(["example.com", "com", "."]);
  });

  it("encodes the root as the empty name", () => {
    const { query } = buildDNSQuery(".", 48);
    expect([...query.slice(12, 15)]).toEqual([0, 0, 48]);
  });

  it("records DNSKEY and DS answers up to the root when the matching answer is signed", async () => {
    const seen: string[] = [];
    const r = await resolve(q => {
      if (qtype(q) !== 16) seen.push(`${qname(q)}/${qtype(q)}`);
      return packet(q, { an: 2, answers: [...txtAnswer(q), ...rrsig] });
    });
    // The stub RRSIG is malformed, so the check fails; the chain is kept as evidence of why
    expect(r.success).toBe(false);
    expect(r.error).toBe("DNSSEC validation failed: short RRSIG");
    expect(r.dnssecChain!.map(e => `${e.name}/${e.type}`)).toEqual([
      "_openauthority.example.com/DNSKEY", "_openauthority.example.com/DS",
      "example.com/DNSKEY", "example.com/DS", "com/DNSKEY", "com/DS", "./DNSKEY"
    ]);
    expect(r.dnssecChain!.every(e => e.resolver === "Cloudflare" && e.response)).toBe(true);
    expect(new Set(seen).size).toBe(7);
    // ...and it is kept in the evidence document
    expect(dnsEvidence(r, HASH).dnssec_chain).toHaveLength(7);
  });

  it("records no chain for unsigned answers", async () => {
    const r = await resolve(q => packet(q));
    expect(r.success).toBe(true);
    expect(r.dnssecChain).toBeUndefined();
    expect(dnsEvidence(r, HASH).dnssec_chain).toBeUndefined();
  });

  it("captures the chain for the apex when the record is found there", async () => {
    const r = await resolve(q => qname(q).startsWith("_openauthority")
      ? packet(q, { an: 0, answers: [] })
      : packet(q, { an: 2, answers: [...txtAnswer(q), ...rrsig] }));
    expect(r.dnssec!.status).toBe("invalid");
    expect(r.dnssecChain![0].name).toBe("example.com");
  });

  it("falls back to a second resolver, and records an entry it could not fetch", async () => {
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      const q = decodeQuery(String(url));
      if (String(url).includes("cloudflare")) return new Response("down", { status: 503 });
      if (qname(q) === "com") return new Response("down", { status: 500 });
      return new Response(packet(q) as BlobPart);
    }));
    const chain = await captureDnssecChain("example.com");
    expect(chain.find(e => e.name === "example.com" && e.type === "DNSKEY")!.resolver).toBe("Google");
    expect(chain.find(e => e.name === "com" && e.type === "DS")).toEqual({ name: "com", type: "DS", error: "Google: HTTP 500 (after 3 attempts)" });
  });
});

describe("DoH retries", () => {
  const url = "https://cloudflare-dns.com/dns-query";
  /** fetch answers each query with the next of `answers` (a packet's flags, a status, or something to throw). */
  function sequence(answers: Array<number | { status: number } | unknown>) {
    const queue = [...answers];
    const f = vi.fn(async (u: string) => {
      const a = queue.shift();
      if (typeof a === "number") return new Response(packet(decodeQuery(String(u)), { flags: a }) as BlobPart);
      if (a && typeof a === "object" && "status" in a) return new Response("", { status: (a as { status: number }).status });
      throw a;
    });
    vi.stubGlobal("fetch", f);
    vi.spyOn(console, "warn").mockImplementation(() => {});
    return f;
  }

  it("asks again after SERVFAIL, waiting 250 ms, and records how many queries it took", async () => {
    const f = sequence([0x8182, 0x8180]);
    const r = await querySingleResolver(url, "example.com");
    expect(r.records).toEqual([TXT]);
    expect(r.attempts).toBe(2);
    expect(f).toHaveBeenCalledTimes(2);
    expect(DNS_RETRY.sleep).toHaveBeenCalledWith(250);
    // Each attempt is a new query with its own ID
    const ids = f.mock.calls.map(c => { const q = decodeQuery(String(c[0])); return (q[0] << 8) | q[1]; });
    expect(new Set(ids).size).toBe(2);
  });

  it("backs off 250 ms then 1 s, and gives up after the third attempt", async () => {
    const f = sequence([{ status: 503 }, { status: 429 }, 0x8182, 0x8180]);
    await expect(querySingleResolver(url, "example.com")).rejects.toMatchObject({
      message: "DNS server returned error RCODE: 2 (after 3 attempts)", attempts: 3
    });
    expect(f).toHaveBeenCalledTimes(3);
    expect(vi.mocked(DNS_RETRY.sleep).mock.calls).toEqual([[250], [1000]]);
  });

  it("retries timeouts and network failures", async () => {
    sequence([new DOMException("timed out", "AbortError"), new TypeError("network down"), 0x8180]);
    expect((await querySingleResolver(url, "example.com")).attempts).toBe(3);
  });

  it("doesn't retry answers: NXDOMAIN, other RCODEs, 4xx, parse errors", async () => {
    for (const first of [0x8183]) {
      const f = sequence([first]);
      expect((await querySingleResolver(url, "example.com")).attempts).toBe(1);
      expect(f).toHaveBeenCalledTimes(1);
    }
    for (const first of [0x8185, { status: 400 }, 0x0100]) {
      const f = sequence([first, 0x8180]);
      await expect(querySingleResolver(url, "example.com")).rejects.toMatchObject({ attempts: 1 });
      expect(f).toHaveBeenCalledTimes(1);
    }
    expect(DNS_RETRY.sleep).not.toHaveBeenCalled();
  });

  it("keeps the last delay when there are more attempts than delays", async () => {
    DNS_RETRY.maxAttempts = 4;
    try {
      sequence([0x8182, 0x8182, 0x8182, 0x8180]);
      expect((await querySingleResolver(url, "example.com")).attempts).toBe(4);
    } finally {
      DNS_RETRY.maxAttempts = 3;
    }
    expect(vi.mocked(DNS_RETRY.sleep).mock.calls).toEqual([[250], [1000], [1000]]);
  });

  it("only treats transient failures as retryable", () => {
    expect(isRetryableDNSError("plain string")).toBe(false);
    expect(isRetryableDNSError(new Error("other"))).toBe(false);
  });

  it("records the attempts in the evidence", async () => {
    const answers = new Map<string, number>();
    vi.stubGlobal("fetch", vi.fn(async (u: string) => {
      const host = new URL(String(u)).host;
      const n = (answers.get(host) ?? 0) + 1;
      answers.set(host, n);
      const flags = host === "dns.google" && n === 1 ? 0x8182 : 0x8180;
      return new Response(packet(decodeQuery(String(u)), { flags }) as BlobPart);
    }));
    vi.spyOn(console, "log").mockImplementation(() => {});
    const r = await verifyDNSTXT("example.com", HASH);
    expect(r.success).toBe(true);
    const ev = dnsEvidence(r, HASH);
    expect(ev.responses.find(x => x.resolver === "Google")!.attempts).toBe(2);
    expect(ev.responses.find(x => x.resolver === "Cloudflare")).not.toHaveProperty("attempts");
  });

  it("uses real timers by default", async () => {
    vi.mocked(DNS_RETRY.sleep).mockRestore();
    vi.useFakeTimers();
    const done = vi.fn();
    void DNS_RETRY.sleep(250).then(done);
    await vi.advanceTimersByTimeAsync(249);
    expect(done).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1);
    expect(done).toHaveBeenCalled();
  });
});

describe("base domains", () => {
  it("strips a leading wildcard or dot", () => {
    expect(extractBaseDomain("*.example.com")).toBe("example.com");
    expect(extractBaseDomain(".example.com")).toBe("example.com");
    expect(extractBaseDomain("example.com")).toBe("example.com");
  });
});

describe("RDAP transport and response checks", () => {
  const network = (o: Record<string, unknown> = {}) => ({
    objectClassName: "ip network", handle: "NET-1", startAddress: "192.0.2.0", endAddress: "192.0.2.255",
    remarks: [{ description: [TXT] }], ...o
  });
  // Registry queries get `responses` in turn; IANA's bootstrap registry gets
  // `bootstrap` (unavailable by default, so the fixed list is used).
  function rdap(responses: Array<Response | Error | unknown>, bootstrap: unknown = new Response("", { status: 404 })) {
    const urls: string[] = [];
    vi.stubGlobal("fetch", vi.fn(async (url: string) => {
      if (String(url).startsWith("https://data.iana.org/")) {
        return bootstrap instanceof Response ? bootstrap.clone() : new Response(JSON.stringify(bootstrap));
      }
      urls.push(String(url));
      const r = responses[Math.min(urls.length - 1, responses.length - 1)];
      if (r instanceof Error) throw r;
      return r instanceof Response ? r : new Response(JSON.stringify(r));
    }));
    return urls;
  }

  it("tries each registry in turn until one answers", async () => {
    const urls = rdap([new Response("", { status: 404 }), new Error("reset"), network()]);
    const r = await verifyWHOIS("192.0.2.0/24", HASH);
    expect(r.success).toBe(true);
    expect(r.rdapProof!.rdapServer).toBe("APNIC");
    expect(urls.map(u => new URL(u).host)).toEqual(["rdap.arin.net", "rdap.db.ripe.net", "rdap.apnic.net"]);
  });

  const IANA = {
    services: [
      [["192.0.0.0/8"], ["http://rdap.arin.net/registry/", "https://rdap.arin.net/registry/"]],
      [["192.0.2.0/23", "not a cidr"], ["https://rdap.example.net"]],      // more specific; no trailing slash
      [["10.0.0.0/8"], ["http://plain.example/"]],                        // no https server: ignored
      "not a service", [["198.51.100.0/24"]]
    ]
  };

  it("asks only the registry IANA's bootstrap names, the most specific one", async () => {
    const urls = rdap([network()], IANA);
    const r = await verifyWHOIS("192.0.2.0/24", HASH);
    expect(r.success).toBe(true);
    expect(urls).toEqual(["https://rdap.example.net/ip/192.0.2.0/24"]);
    expect(r.rdapProof!.rdapServer).toBe("rdap.example.net");
  });

  it("names the RIR, and doesn't fall back when the named registry fails", async () => {
    let urls = rdap([network()], IANA);
    expect((await verifyWHOIS("192.0.4.0/24", HASH)).rdapProof!.rdapServer).toBe("ARIN");
    expect(urls).toEqual(["https://rdap.arin.net/registry/ip/192.0.4.0/24"]);
    urls = rdap([new Response("", { status: 503 })], IANA);
    expect((await verifyWHOIS("192.0.4.0/24", HASH)).error).toMatch(/from any RIR/);
    expect(urls).toHaveLength(1);
  });

  it("caches the bootstrap registry for a day", async () => {
    vi.useFakeTimers();
    const fetches = () => (fetch as any).mock.calls.filter((c: any[]) => String(c[0]).includes("iana")).length;
    rdap([network()], IANA);
    await verifyWHOIS("192.0.2.0/24", HASH);
    await verifyWHOIS("192.0.2.0/24", HASH);
    expect(fetches()).toBe(1);
    vi.advanceTimersByTime(24 * 60 * 60 * 1000);
    await verifyWHOIS("192.0.2.0/24", HASH);
    expect(fetches()).toBe(2);
  });

  it("falls back to every RIR when the bootstrap doesn't cover the range or is malformed", async () => {
    const urls = rdap([network({ startAddress: "10.0.0.0", endAddress: "10.255.255.255" })], IANA);
    await verifyWHOIS("10.0.0.0/8", HASH);
    expect(new URL(urls[0]).host).toBe("rdap.arin.net");
    clearRdapBootstrapCache();
    rdap([network()], { nothing: true });
    expect((await verifyWHOIS("192.0.2.0/24", HASH)).rdapProof!.rdapServer).toBe("ARIN");
  });

  it("fails when no registry answers", async () => {
    rdap([new Response("", { status: 500 })]);
    const r = await verifyWHOIS("192.0.2.0/24", HASH);
    expect(r.error).toBe("RDAP query failed: Could not query RDAP for IP range from any RIR");
  });

  it("gives up on a registry that doesn't answer in time", async () => {
    vi.useFakeTimers();
    let calls = 0;
    vi.stubGlobal("fetch", vi.fn((u: string, init: RequestInit) => {
      if (String(u).startsWith("https://data.iana.org/")) return Promise.resolve(new Response("", { status: 404 }));
      if (++calls > 1) return Promise.resolve(new Response(JSON.stringify(network())));
      return new Promise((_, reject) => init.signal!.addEventListener("abort", () => reject(new Error("aborted"))));
    }));
    const pending = verifyWHOIS("192.0.2.0/24", HASH);
    await vi.advanceTimersByTimeAsync(10000);
    expect((await pending).rdapProof!.rdapServer).toBe("RIPE");
  });

  it("treats a bare address as a single host", async () => {
    rdap([network()]);
    expect((await verifyWHOIS("192.0.2.7", HASH)).ip).toBe("192.0.2.7/32");
    rdap([network({ startAddress: "2001:db8::", endAddress: "2001:db8::ffff" })]);
    expect((await verifyWHOIS("2001:db8::1", HASH)).ip).toBe("2001:db8::1/128");
  });

  it("rejects responses that aren't objects", async () => {
    rdap([null]);
    expect((await verifyWHOIS("192.0.2.0/24", HASH)).error).toMatch(/not an "ip network" object/);
    rdap(["text"]);
    expect((await verifyWHOIS("192.0.2.0/24", HASH)).error).toMatch(/not an "ip network" object/);
  });

  it("rejects networks without a usable address range", async () => {
    for (const o of [
      { startAddress: "nonsense" },
      { startAddress: "192.0.2.0", endAddress: "2001:db8::" },
      { startAddress: "192.0.2.255", endAddress: "192.0.2.0" },
    ]) {
      rdap([network(o)]);
      expect((await verifyWHOIS("192.0.2.0/24", HASH)).error).toMatch(/has no valid address range/);
    }
  });

  it("names the range when the network has no handle", async () => {
    rdap([network({ handle: undefined, startAddress: "192.0.2.0", endAddress: "192.0.2.127" })]);
    expect((await verifyWHOIS("192.0.2.0/24", HASH)).error).toMatch(/^RDAP network  \(192\.0\.2\.0 - 192\.0\.2\.127\)/);
    rdap([network({ handle: 7, remarks: [] })]);
    const r = await verifyWHOIS("192.0.2.0/24", HASH);
    expect(r.error).toMatch(/remarks of RDAP network 192\.0\.2\.0\/24\./);
    expect(r.rdapProof!.networkHandle).toBeUndefined();
  });

  it("skips malformed remarks", async () => {
    rdap([network({ remarks: [null, { description: "flat string" }, { description: [42, "unrelated", TXT.toUpperCase()] }] })]);
    const r = await verifyWHOIS("192.0.2.0/24", HASH);
    expect(r.success).toBe(true);
    expect(r.rdapProof!.matchedText).toBe(TXT.toUpperCase());
    rdap([network({ remarks: "not a list" })]);
    expect((await verifyWHOIS("192.0.2.0/24", HASH)).success).toBe(false);
  });
});
