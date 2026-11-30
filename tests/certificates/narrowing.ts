import { describe, it, expect } from "vitest";
import { dnsConstraintCovers, emailConstraintCovers, constraintBroadenings } from "../../src/certificate";
import { NameConstraints } from "../../src/types";

const nc = (o: Partial<NameConstraints> = {}): NameConstraints => ({
  permittedDNS: [], permittedIP: [], permittedEmail: [], excludedDNS: [], excludedIP: [], excludedEmail: [], ...o
});

describe("constraint coverage (RFC 5280 semantics)", () => {
  it("dNSName", () => {
    expect(dnsConstraintCovers("example.com", "example.com")).toBe(true);
    expect(dnsConstraintCovers("example.com", "www.example.com")).toBe(true);
    expect(dnsConstraintCovers("example.com", ".example.com")).toBe(true);
    expect(dnsConstraintCovers(".example.com", "example.com")).toBe(false);      // the apex wasn't permitted
    expect(dnsConstraintCovers(".example.com", ".example.com")).toBe(true);
    expect(dnsConstraintCovers(".example.com", "a.example.com")).toBe(true);
    expect(dnsConstraintCovers("example.com", "badexample.com")).toBe(false);
    expect(dnsConstraintCovers("", "anything.test")).toBe(true);
    expect(dnsConstraintCovers("example.com", "")).toBe(false);
    expect(dnsConstraintCovers("Example.COM.", "WWW.example.com")).toBe(true);
  });

  it("rfc822Name", () => {
    expect(emailConstraintCovers("example.com", "a@example.com")).toBe(true);
    expect(emailConstraintCovers("example.com", "a@sub.example.com")).toBe(false);
    expect(emailConstraintCovers("example.com", ".example.com")).toBe(false);
    expect(emailConstraintCovers("a@example.com", "b@example.com")).toBe(false);
    expect(emailConstraintCovers("A@Example.com", "a@example.com")).toBe(true);
    expect(emailConstraintCovers(".example.com", "sub.example.com")).toBe(true);
    expect(emailConstraintCovers(".example.com", "x@sub.example.com")).toBe(true);
    expect(emailConstraintCovers(".example.com", "x@example.com")).toBe(false);
    expect(emailConstraintCovers(".example.com", ".sub.example.com")).toBe(true);
    expect(emailConstraintCovers(".example.com", "example.com")).toBe(false);
  });
});

describe("constraintBroadenings", () => {
  const prev = nc({ permittedDNS: ["example.com"], permittedEmail: ["example.com"], excludedDNS: ["bad.example.com"] });

  it("accepts the same, or narrower, constraints, including newly excluded IP addresses", () => {
    expect(constraintBroadenings(prev, prev)).toEqual([]);
    expect(constraintBroadenings(prev, nc({
      permittedDNS: ["www.example.com"], permittedEmail: ["a@example.com"],
      excludedDNS: ["example.com"], excludedIP: ["0.0.0.0/0", "::/0"]
    }))).toEqual([]);
    // IP ranges were unconstrained before, so permitting some is narrower
    expect(constraintBroadenings(prev, { ...prev, permittedIP: ["192.0.2.0/24"] })).toEqual([]);
    expect(constraintBroadenings(nc({ permittedDNS: ["x.test"], permittedIP: ["10.0.0.0/8"] }),
      nc({ permittedDNS: ["x.test"], permittedIP: ["10.1.0.0/16"] }))).toEqual([]);
  });

  it("names every broadening", () => {
    expect(constraintBroadenings(prev, nc({
      permittedDNS: ["example.com", "other.test"], excludedIP: []
    }))).toEqual([
      'permitted DNS name "other.test" was not permitted before',
      'excluded DNS name "bad.example.com" is no longer excluded',
      "no email is permitted any more, which permits every email"
    ]);
    expect(constraintBroadenings(nc({ permittedDNS: ["x.test"], permittedIP: ["10.1.0.0/16"], excludedIP: ["::/0"] }),
      nc({ permittedDNS: ["x.test"], permittedIP: ["10.0.0.0/8"] }))).toEqual([
      'permitted IP range "10.0.0.0/8" was not permitted before',
      'excluded IP range "::/0" is no longer excluded'
    ]);
  });
});
