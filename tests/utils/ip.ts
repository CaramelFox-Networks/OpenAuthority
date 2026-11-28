import { describe, it, expect } from "vitest";
import {
  parseIPv4,
  parseIPv6,
  formatIP,
  parseCIDR,
  ipRangeFromConstraintBytes,
  rangeCovers
} from "../../src/utils/ip";

describe("IP parsing", () => {
  it("parses IPv4", () => {
    expect(parseIPv4("10.0.0.1")).toBe(0x0a000001n);
    expect(() => parseIPv4("256.0.0.1")).toThrow();
    expect(() => parseIPv4("1.2.3")).toThrow();
    expect(() => parseIPv4("01x.2.3.4")).toThrow();
  });

  it("parses IPv6 with and without compression", () => {
    expect(parseIPv6("::")).toBe(0n);
    expect(parseIPv6("::1")).toBe(1n);
    expect(parseIPv6("2001:db8::")).toBe(0x20010db8n << 96n);
    expect(parseIPv6("2001:db8:0:0:0:0:0:1")).toBe((0x20010db8n << 96n) | 1n);
    expect(() => parseIPv6("1::2::3")).toThrow();
    expect(() => parseIPv6("1:2:3:4:5:6:7")).toThrow();
    expect(() => parseIPv6("1:2:3:4:5:6:7:8::")).toThrow();
  });

  it("formats IPv6 per RFC 5952", () => {
    expect(formatIP(6, 0n)).toBe("::");
    expect(formatIP(6, parseIPv6("2001:db8:0:0:1:0:0:1"))).toBe("2001:db8::1:0:0:1");
    expect(formatIP(6, parseIPv6("2001:db8:0:1:1:1:1:1"))).toBe("2001:db8:0:1:1:1:1:1");
  });
});

describe("parseCIDR", () => {
  it("clears host bits", () => {
    const r = parseCIDR("10.1.2.3/8");
    expect(r.cidr).toBe("10.0.0.0/8");
    expect(r.start).toBe(0x0a000000n);
    expect(r.end).toBe(0x0affffffn);
  });

  it("handles /0", () => {
    expect(parseCIDR("0.0.0.0/0").end).toBe(0xffffffffn);
    expect(parseCIDR("::/0").cidr).toBe("::/0");
  });

  it("rejects bad prefixes", () => {
    expect(() => parseCIDR("10.0.0.0/33")).toThrow();
    expect(() => parseCIDR("10.0.0.0")).toThrow();
    expect(() => parseCIDR("10.0.0.0/x")).toThrow();
  });
});

describe("ipRangeFromConstraintBytes", () => {
  it("decodes IPv4 address+mask", () => {
    const r = ipRangeFromConstraintBytes(new Uint8Array([10, 0, 0, 0, 255, 0, 0, 0]));
    expect(r.cidr).toBe("10.0.0.0/8");
  });

  it("decodes IPv6 address+mask", () => {
    const bytes = new Uint8Array(32);
    bytes.set([0x20, 0x01, 0x0d, 0xb8], 0);
    bytes.set([0xff, 0xff, 0xff, 0xff], 16);
    expect(ipRangeFromConstraintBytes(bytes).cidr).toBe("2001:db8::/32");
  });

  it("decodes the all-zero exclusions", () => {
    expect(ipRangeFromConstraintBytes(new Uint8Array(8)).cidr).toBe("0.0.0.0/0");
    expect(ipRangeFromConstraintBytes(new Uint8Array(32)).cidr).toBe("::/0");
  });

  it("rejects non-contiguous masks", () => {
    expect(() =>
      ipRangeFromConstraintBytes(new Uint8Array([10, 0, 1, 0, 255, 0, 255, 0]))
    ).toThrow(/Non-contiguous/);
  });

  it("rejects unexpected lengths", () => {
    expect(() => ipRangeFromConstraintBytes(new Uint8Array(4))).toThrow();
    expect(() => ipRangeFromConstraintBytes(new Uint8Array(16))).toThrow();
  });
});

describe("rangeCovers", () => {
  it("requires full containment", () => {
    const slash8 = parseCIDR("1.0.0.0/8");
    const slash24 = parseCIDR("1.0.0.0/24");
    expect(rangeCovers(slash8, slash24)).toBe(true);
    expect(rangeCovers(slash24, slash8)).toBe(false);
    expect(rangeCovers(slash8, slash8)).toBe(true);
  });

  it("never matches across IP versions", () => {
    expect(rangeCovers(parseCIDR("0.0.0.0/0"), parseCIDR("::/128"))).toBe(false);
  });
});
