import { describe, it, expect } from "vitest";
import { replayStatus } from "../../src/trust/log-eligibility";

const ev = (check_type: string, details = "") => ({ check_type, details } as any);

describe("status replay across a re-enrollment", () => {
  it("carries the status through superseded -> reenrolled", () => {
    expect(replayStatus([ev("certificate_added"), ev("certificate_superseded")])).toBe("superseded");
    expect(replayStatus([ev("certificate_added"), ev("certificate_superseded"), ev("certificate_reenrolled")])).toBe("probationary");
    expect(replayStatus([ev("certificate_added"), ev("certificate_promoted"), ev("certificate_superseded"),
                         ev("certificate_reenrolled")])).toBe("active");
  });

  it("can't revive a revoked CA, and ignores a re-enrollment of nothing superseded", () => {
    expect(replayStatus([ev("certificate_added"), ev("certificate_revoked"), ev("certificate_superseded"),
                         ev("certificate_reenrolled")])).toBe("revoked");
    expect(replayStatus([ev("certificate_added"), ev("certificate_reenrolled")])).toBe("probationary");
  });
});
