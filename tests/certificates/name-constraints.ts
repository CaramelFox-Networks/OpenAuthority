import "reflect-metadata";
import { describe, it, expect } from "vitest";
import { parseCertificate, emailConstraintCoveredByDNS } from "../../src/certificate";
import { makeCA, V4_ALL, V6_ALL, DNS_ALL } from "../helpers/certs";

describe("Name Constraints policy", () => {
  it("accepts a DNS-only CA with no IP constraints (IP names are not checked)", async () => {
    const pem = await makeCA([{ dns: "example.com" }], []);
    const parsed = await parseCertificate(pem);
    expect(parsed.nameConstraints.permittedDNS).toEqual(["example.com"]);
    expect(parsed.nameConstraints.permittedIP).toEqual([]);
  });

  it("records IP exclusions when present", async () => {
    const pem = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL]);
    const parsed = await parseCertificate(pem);
    expect(parsed.nameConstraints.permittedDNS).toEqual(["example.com"]);
    expect(parsed.nameConstraints.permittedIP).toEqual([]);
    expect(parsed.nameConstraints.excludedIP).toEqual(["0.0.0.0/0", "::/0"]);
  });

  it("rejects an IP-only CA that does not exclude DNS names", async () => {
    const pem = await makeCA([{ ip: [10, 0, 0, 0, 255, 0, 0, 0] }], []);
    await expect(parseCertificate(pem)).rejects.toThrow(/every DNS name/);
  });

  it("accepts an IP-only CA that excludes all DNS names", async () => {
    const pem = await makeCA([{ ip: [10, 0, 0, 0, 255, 0, 0, 0] }], [DNS_ALL]);
    const parsed = await parseCertificate(pem);
    expect(parsed.nameConstraints.permittedIP).toEqual(["10.0.0.0/8"]);
  });

  it("parses IP constraints alongside DNS constraints", async () => {
    // Regression: the asn1-x509 iPAddress converter returns a string, and the
    // old code did `new Uint8Array(string)`, silently dropping every IP constraint.
    const pem = await makeCA(
      [{ dns: "example.com" }, { ip: [192, 0, 2, 0, 255, 255, 255, 0] }],
      []
    );
    const parsed = await parseCertificate(pem);
    expect(parsed.nameConstraints.permittedDNS).toEqual(["example.com"]);
    expect(parsed.nameConstraints.permittedIP).toEqual(["192.0.2.0/24"]);
  });

  it("normalizes host bits in IP constraints", async () => {
    const pem = await makeCA([{ ip: [10, 1, 2, 3, 255, 0, 0, 0] }], [DNS_ALL]);
    const parsed = await parseCertificate(pem);
    expect(parsed.nameConstraints.permittedIP).toEqual(["10.0.0.0/8"]);
  });

  it("rejects non-contiguous IP masks", async () => {
    const pem = await makeCA([{ ip: [10, 0, 1, 0, 255, 0, 255, 0] }], [DNS_ALL]);
    await expect(parseCertificate(pem)).rejects.toThrow(/Non-contiguous/);
  });

  it("rejects malformed iPAddress lengths instead of ignoring them", async () => {
    const pem = await makeCA([{ dns: "example.com" }, { ip: [10, 0, 0, 0] }], [V4_ALL, V6_ALL]);
    await expect(parseCertificate(pem)).rejects.toThrow(/length/);
  });

  it("rejects permitted name types that cannot be verified", async () => {
    const pem = await makeCA(
      [{ dns: "example.com" }, { uri: "example.com" }],
      []
    );
    await expect(parseCertificate(pem)).rejects.toThrow(/uniformResourceIdentifier/);
  });

  it("accepts email constraints under a permitted DNS name", async () => {
    const pem = await makeCA(
      [{ dns: "example.com" }, { email: "example.com" }, { email: ".example.com" }, { email: "ops@mail.example.com" }],
      []
    );
    const parsed = await parseCertificate(pem);
    expect(parsed.nameConstraints.permittedEmail).toEqual(["example.com", ".example.com", "ops@mail.example.com"]);
  });

  it("rejects email constraints outside every permitted DNS name", async () => {
    const pem = await makeCA([{ dns: "example.com" }, { email: "gmail.com" }], []);
    await expect(parseCertificate(pem)).rejects.toThrow(/"gmail.com".*not within any permitted DNS name/);
  });

  it("rejects email constraints on an IP-only CA", async () => {
    const pem = await makeCA([{ ip: [10, 0, 0, 0, 255, 0, 0, 0] }, { email: "example.com" }], [DNS_ALL]);
    await expect(parseCertificate(pem)).rejects.toThrow(/rfc822Name/);
  });

  // Shapes of the two live CAs revoked on 2026-11-28 (synthesised, same constraints)
  it("accepts the CaramelFox root's constraint shape", async () => {
    const pem = await makeCA([
      { dns: ".caramelfox.net" }, { dns: "caramelfox.net" },
      { email: ".caramelfox.net" }, { email: "caramelfox.net" }
    ], []);
    await expect(parseCertificate(pem)).resolves.toBeDefined();
  });

  it("accepts the WinterFox root's constraint shape", async () => {
    const pem = await makeCA([{ dns: ".winterfox.tech" }], []);
    await expect(parseCertificate(pem)).resolves.toBeDefined();
  });

  it("allows excluded name types it does not verify", async () => {
    const pem = await makeCA(
      [{ dns: "example.com" }],
      [V4_ALL, V6_ALL, { email: "" }]
    );
    await expect(parseCertificate(pem)).resolves.toBeDefined();
  });

  it("rejects a non-critical Name Constraints extension", async () => {
    const pem = await makeCA([{ dns: "example.com" }], [V4_ALL, V6_ALL], { critical: false });
    await expect(parseCertificate(pem)).rejects.toThrow(/critical/);
  });

  it("still rejects CAs with no permitted DNS or IP names", async () => {
    const pem = await makeCA([], [DNS_ALL, V4_ALL, V6_ALL]);
    await expect(parseCertificate(pem)).rejects.toThrow(/Unconstrained root CAs/);
  });
});

describe("emailConstraintCoveredByDNS", () => {
  const cases: Array<[string, string[], boolean]> = [
    // host form: mailboxes at exactly that host
    ["example.com", ["example.com"], true],
    ["mail.example.com", ["example.com"], true],
    ["example.com", [".example.com"], false],   // apex not in subdomain-only DNS constraint
    ["mail.example.com", [".example.com"], true],
    // subdomain form
    [".example.com", ["example.com"], true],
    [".example.com", [".example.com"], true],
    [".mail.example.com", [".example.com"], true],
    [".com", ["example.com"], false],
    // mailbox form
    ["ops@example.com", ["example.com"], true],
    ["ops@EXAMPLE.com", ["example.com"], true],
    ["ops@example.org", ["example.com"], false],
    // look-alikes and junk
    ["notexample.com", ["example.com"], false],
    ["example.com.evil.net", ["example.com"], false],
    ["", ["example.com"], false],
    ["@", ["example.com"], false],
    ["example.com", [], false],
  ];

  for (const [email, dns, expected] of cases) {
    it(`${JSON.stringify(email)} under ${JSON.stringify(dns)} -> ${expected}`, () => {
      expect(emailConstraintCoveredByDNS(email, dns)).toBe(expected);
    });
  }
});
