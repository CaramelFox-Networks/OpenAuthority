import "reflect-metadata";
import { describe, it, expect } from "vitest";
import { parseCertificate } from "../../src/certificate";
import { makeCA, V4_ALL, V6_ALL, DNS_ALL } from "../helpers/certs";


describe("Name Constraints: every name type must be bounded", () => {
  it("rejects a DNS-only CA that does not exclude IP addresses", async () => {
    const pem = await makeCA([{ dns: "example.com" }], []);
    await expect(parseCertificate(pem)).rejects.toThrow(/every IP address/);
  });

  it("rejects a DNS-only CA that excludes only IPv4", async () => {
    const pem = await makeCA([{ dns: "example.com" }], [V4_ALL]);
    await expect(parseCertificate(pem)).rejects.toThrow(/::\/0/);
  });

  it("accepts a DNS-only CA that excludes all IPv4 and IPv6", async () => {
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
      [{ dns: "example.com" }, { email: "example.com" }],
      [V4_ALL, V6_ALL]
    );
    await expect(parseCertificate(pem)).rejects.toThrow(/rfc822Name/);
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
