import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { DnssecValidator, T_TXT } from "../../src/dnssec";

// Zones signed by dnspython, with the outcome the monitor's validator gives
// (conformance/make-dnssec.py). Both implementations must agree.
const vectors = JSON.parse(readFileSync(new URL("../../conformance/dnssec.json", import.meta.url), "utf8"));
const b = (s: string) => Uint8Array.from(Buffer.from(s, "base64"));

describe("DNSSEC vectors (agree with the monitor)", () => {
  for (const v of vectors) {
    it(v.name, async () => {
      const validator = new DnssecValidator(v.messages.map(b), v.at, v.anchors);
      const result = validator.validate(v.qname, T_TXT);
      const zone = v.qname.split(".").slice(1).join(".");
      if (v.name.startsWith("algorithm 16")) {
        // Ed448 isn't in WebCrypto: not validated here, and reported as unsupported
        await expect(result).rejects.toThrow("verifies the signature (alg 16)");
        expect(validator.hasSupportedSignature(v.qname, T_TXT)).toBe(false);
      } else if (v.monitor.status === "proven" || v.monitor.status === "weak") {
        expect(await result).toBe(zone);
        expect(validator.hasSupportedSignature(v.qname, T_TXT)).toBe(true);
        expect(validator.weakLinks(zone)).toEqual(v.monitor.weak_links);
      } else if (v.monitor.status === "unsigned") {
        await expect(result).rejects.toThrow(`${v.qname} type 16: unsigned`);
      } else if (v.name.startsWith("unsigned answer in a zone")) {
        await expect(result).rejects.toThrow(`${v.qname} type 16: unsigned`);
        expect(await validator.signedZoneOf(v.qname)).toBe(zone);
      } else {
        await expect(result).rejects.toThrow(v.monitor.detail);
      }
    });
  }
});
