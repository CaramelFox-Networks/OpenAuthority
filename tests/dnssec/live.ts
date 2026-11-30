import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { DnssecValidator, T_TXT } from "../../src/dnssec";

const docs = JSON.parse(readFileSync(new URL("../../monitor/testdata/dnssec-live-evidence.json", import.meta.url), "utf8"));
const b = (s: string) => Uint8Array.from(Buffer.from(s, "base64"));

describe("live zones (real signatures)", () => {
  for (const [domain, doc] of Object.entries<any>(docs)) {
    it(`proves _openauthority.${domain} to the IANA root`, async () => {
      const at = Math.floor(Date.parse(doc.captured_at) / 1000);
      const answer = doc.responses.find((r: any) => r.ok && r.response);
      const v = new DnssecValidator([b(answer.response), ...doc.dnssec_chain.filter((e: any) => e.response).map((e: any) => b(e.response))], at);
      expect(await v.validate(`_openauthority.${domain}`, T_TXT)).toBe(domain);
    });
  }
});
