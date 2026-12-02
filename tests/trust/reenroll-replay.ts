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

  it("skips the status events an adopted CA had before its re-enrollment", () => {
    const at = (ca_id: number, tree_position: number, check_type: string) => ({ ca_id, tree_position, check_type, details: "" } as any);
    // CA 2 was uploaded on its own (position 5), then CA 1 re-enrolled into it
    const history = [at(1, 0, "certificate_added"), at(1, 3, "certificate_promoted"), at(2, 5, "certificate_added"),
                     at(1, 7, "certificate_superseded"), at(2, 8, "certificate_reenrolled")];
    expect(replayStatus(history)).toBe("active");
    // ...but not what happened after it
    expect(replayStatus([...history, at(2, 9, "certificate_revoked")])).toBe("revoked");
  });
});
