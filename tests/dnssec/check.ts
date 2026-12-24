import { describe, it, expect, vi, afterEach } from "vitest";
import { readFileSync } from "node:fs";
import type { TrustAnchor } from "../../src/dnssec";

// The DNS check, end to end, against zones signed by dnspython
// (conformance/dnssec.json), served through stubbed DNS-over-HTTPS.

let anchors: readonly TrustAnchor[] = [];
vi.mock("../../src/dnssec", async (importOriginal) => {
  const real = await importOriginal<typeof import("../../src/dnssec")>();
  // The test zones have their own root key
  class DnssecValidator extends real.DnssecValidator {
    constructor(messages: Uint8Array[], at: number) { super(messages, at, anchors); }
  }
  return { ...real, DnssecValidator };
});

import { verifyDNSTXT } from "../../src/verification";
import { dnsEvidence } from "../../src/services/evidence";

const vectors = JSON.parse(readFileSync(new URL("../../conformance/dnssec.json", import.meta.url), "utf8"));
const vector = (name: string) => vectors.find((v: any) => v.name === name);
const HASH = "ab".repeat(64);
const b = (s: string) => Uint8Array.from(Buffer.from(s, "base64"));

function question(msg: Uint8Array): string {
  const labels: string[] = [];
  let i = 12;
  for (; msg[i] !== 0; i += msg[i] + 1) labels.push(new TextDecoder().decode(msg.slice(i + 1, i + 1 + msg[i])).toLowerCase());
  return `${labels.join(".")}/${(msg[i + 1] << 8) | msg[i + 2]}`;
}

/** Answer every DoH query from `messages` (by question), or `byHost` (by resolver and question), or with an empty answer. */
function serve(messages: Uint8Array[], at: number, byHost = new Map<string, Uint8Array>()) {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(at * 1000);
  const byQuestion = new Map(messages.map(m => [question(m), m]));
  vi.stubGlobal("fetch", vi.fn(async (url: string) => {
    const q = Uint8Array.from(Buffer.from(new URL(url).searchParams.get("dns")!, "base64url"));
    const found = byHost.get(`${new URL(url).hostname}/${question(q)}`) ?? byQuestion.get(question(q));
    const reply = found ? Uint8Array.from(found) : Uint8Array.from([...q.slice(0, 12), ...q.slice(12)]);
    if (!found) { reply[2] |= 0x80; reply[6] = reply[7] = reply[8] = reply[9] = reply[10] = reply[11] = 0; }
    reply[0] = q[0]; reply[1] = q[1];                     // the query's ID
    return new Response(reply.slice(0, found ? reply.length : q.length - 11) as BlobPart);
  }));
}

function check(v: any, messages: Uint8Array[] = v.messages.map(b)) {
  anchors = v.anchors;
  serve(messages, v.at);
  return verifyDNSTXT("ca.test", HASH);
}

afterEach(() => { vi.unstubAllGlobals(); vi.useRealTimers(); vi.restoreAllMocks(); });
vi.spyOn(console, "log").mockImplementation(() => {});

describe("DNSSEC at check time", () => {
  it("passes a signed answer that validates to the root, and keeps the chain", async () => {
    const r = await check(vector("algorithm 15, root 15, DS digest 2"));
    expect(r.success).toBe(true);
    expect(r.dnssec).toEqual({ status: "proven", detail: "_openauthority.ca.test signed by ca.test", weak_links: [] });
    expect(dnsEvidence(r, HASH)).toMatchObject({ dnssec: { status: "proven", weak_links: [] }, dnssec_chain: expect.any(Array) });
  });

  it("calls an answer weak when the domain's own zones use weak algorithms (ECDSA P-256, a SHA-1 DS)", async () => {
    const r = await check(vector("algorithm 13, root 8, DS digest 1"));
    expect(r.success).toBe(true);   // weak still validates: the record is there
    expect(r.dnssec).toEqual({
      status: "weak",
      detail: "_openauthority.ca.test signed by ca.test, with weak algorithms in its own zones: " +
              "ca.test: DS digest SHA-1 only; ca.test: ECDSA P-256 (alg 13)",
      weak_links: [
        { zone: "ca.test", problem: "DS digest SHA-1 only" }, { zone: "ca.test", problem: "ECDSA P-256 (alg 13)" },
        { zone: "test", problem: "DS digest SHA-1 only" }, { zone: "test", problem: "ECDSA P-256 (alg 13)" }
      ]
    });
  });

  it("keeps an answer proven when only the TLD or root is weak, and records it", async () => {
    const r = await check(vector("algorithm 14, root 13, DS digest 2"));
    expect(r.dnssec).toEqual({ status: "proven", detail: "_openauthority.ca.test signed by ca.test",
                               weak_links: [{ zone: ".", problem: "ECDSA P-256 (alg 13)" }] });
  });

  it("fails a signed answer that doesn't validate", async () => {
    const r = await check(vector("expired signature"));
    expect(r.success).toBe(false);
    expect(r.error).toBe("DNSSEC validation failed: _openauthority.ca.test type 16: signature not valid at the check time");
    expect(r.foundHash).toBeUndefined();
    expect(r.dnssecChain).toBeDefined();
  });

  it("fails an unsigned answer from a zone the chain proves signed (stripped signatures)", async () => {
    const r = await check(vector("unsigned answer in a zone that the chain proves signed"));
    expect(r.success).toBe(false);
    expect(r.error).toBe("DNSSEC validation failed: ca.test is DNSSEC-signed, but no resolver's answer carried signatures");
  });

  it("passes an unsigned zone on resolver agreement alone, without recording a chain", async () => {
    const v = vector("unsigned answer");
    const r = await check(v, [b(v.messages[0])]);       // no DNSKEY or DS anywhere
    expect(r.success).toBe(true);
    expect(r.dnssec).toEqual({ status: "unsigned" });
    expect(r.dnssecChain).toBeUndefined();
  });

  it("can't check Ed448, so passes it as unsupported", async () => {
    const r = await check(vector("algorithm 16, root 8, DS digest 2"));
    expect(r.success).toBe(true);
    expect(r.dnssec!.status).toBe("unsupported");
  });

  it("doesn't accept unsupported signatures on a zone whose keys it can check", async () => {
    // A signed zone (ECDSA) answering with only an Ed448 signature: someone swapped them
    const good = vector("algorithm 13, root 8, DS digest 1");
    const ed448 = vector("algorithm 16, root 8, DS digest 2");
    const r = await check(good, [b(ed448.messages[0]), ...good.messages.slice(1).map(b)]);
    expect(r.success).toBe(false);
    expect(r.error).toBe("DNSSEC validation failed: ca.test is signed with keys that can't be used for its answer");
  });

  // The evidence documents that the client and the monitor are tested with, as this service decides them
  const documents = JSON.parse(readFileSync(new URL("../../conformance/dnssec-evidence.json", import.meta.url), "utf8"));
  it.each(documents.map((d: any) => [d.name, d]))("decides: %s", async (_, d: any) => {
    anchors = d.anchors;
    serve(d.served_chain.map((e: any) => b(e.response)), d.at, new Map(d.document.responses.map((r: any) =>
      [`${new URL(r.url).hostname}/${r.query}/16`, b(r.response)])));
    const r = await verifyDNSTXT(d.document.domain, HASH);
    expect([r.dnssec!.status, r.success]).toEqual([d.service, d.document.success]);
    // An unsigned answer has its chain in the evidence if a zone above it is signed, to show why that is right
    expect(r.dnssecChain !== undefined).toBe(d.chain_recorded);
    if (d.service === "unsigned" && d.chain_recorded) expect(r.dnssec!.detail).toMatch(/^c[ao]\.test is signed, and delegates _openauthority\..* without DNSSEC$/);
  });

  it("treats an unreadable chain as proving nothing", async () => {
    const v = vector("unsigned answer in a zone that the chain proves signed");
    const full = b(v.messages.find((m: string) => question(b(m)) === "ca.test/48"));
    const junk = full.slice(0, full.length - 10);              // the zone's DNSKEY answer, cut short
    const r = await check(v, [b(v.messages[0]), junk]);
    expect(r.dnssec).toEqual({ status: "unsigned" });
  });
});
