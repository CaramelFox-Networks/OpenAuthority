import { describe, it, expect } from "vitest";
import {
  canonicalizeJSON,
  canonicalizeString,
  hasRepeatedKey,
  stringToUTF16CodeUnits
} from "../../src/utils/json";


describe("canonicalizeJSON", () => {
  it("sorts keys", () => {
    expect(
      canonicalizeJSON({
        z: 1,
        a: 2
      })
    ).toBe('{"a":2,"z":1}');
  });

  it("canonicalizes nested objects", () => {
    expect(
      canonicalizeJSON({
        b: {
          z: 1,
          a: 2
        }
      })
    ).toBe(
      '{"b":{"a":2,"z":1}}'
    );
  });

  it("preserves array order", () => {
    expect(
      canonicalizeJSON([3, 2, 1])
    ).toBe("[3,2,1]");
  });

  it("rejects NaN", () => {
    expect(() =>
      canonicalizeJSON({ x: NaN })
    ).toThrow();
  });

  it("rejects Infinity", () => {
    expect(() =>
      canonicalizeJSON({ x: Infinity })
    ).toThrow();
  });
});

describe("canonicalizeString", () => {
  it("escapes quotes", () => {
  expect(canonicalizeString('a"b'))
    .toBe('"a\\"b"');
  });

  it("escapes newlines", () => {
    expect(
      canonicalizeString("a\nb")
    ).toBe('"a\\nb"');
  });

  it("rejects lone surrogate", () => {
    expect(() =>
      canonicalizeString("\uD800")
    ).toThrow();
  });
});

describe("json edge coverage", () => {
  it("handles primitives", () => {
    expect(canonicalizeJSON(null)).toBe("null");
    expect(canonicalizeJSON(true)).toBe("true");
    expect(canonicalizeJSON(false)).toBe("false");
  });

  it("rejects unsupported types", () => {
    expect(() =>
      canonicalizeJSON(Symbol("x") as any)
    ).toThrow();
  });

  it("returns utf16 code units", () => {
    expect(stringToUTF16CodeUnits("AB"))
      .toEqual([65,66]);
  });

  it("escapes control characters", () => {
    expect(canonicalizeString("\b\t\f\r"))
      .toContain("\\b");
  });

  it("rejects lone low surrogate", () => {
    expect(() =>
      canonicalizeString("\uDC00")
    ).toThrow();
  });

  it("rejects bad surrogate pair", () => {
    expect(() =>
      canonicalizeString("\uD800A")
    ).toThrow();
  });
});
// Cases mutation testing found untested (each was a surviving mutant)
describe("canonicalizeJSON limits and errors", () => {
  const nested = (depth: number, make: (inner: unknown) => unknown) => {
    let v: unknown = 1;
    for (let i = 0; i < depth; i++) v = make(v);
    return v;
  };

  it("allows exactly the maximum depth, in objects and in arrays", () => {
    expect(() => canonicalizeJSON(nested(100, v => ({ a: v })))).not.toThrow();
    expect(() => canonicalizeJSON(nested(101, v => ({ a: v })))).toThrow(/max recursion depth of 100/);
    expect(() => canonicalizeJSON(nested(101, v => [v]))).toThrow(/max recursion depth of 100/);
  });

  it("names what it rejects", () => {
    expect(() => canonicalizeJSON(NaN)).toThrow("NaN and Infinity are not permitted in canonical JSON");
    expect(() => canonicalizeJSON(undefined)).toThrow("Unsupported type for JSON canonicalization: undefined");
    expect(() => canonicalizeString("a\uD800")).toThrow("Invalid Unicode: lone high surrogate at end of string");
  });

  it("rejects every unpaired surrogate, up to the ends of the range", () => {
    expect(() => canonicalizeString("\uD800")).toThrow("high surrogate not followed by low surrogate");
    expect(() => canonicalizeString("\uDBFF\uDBFF")).toThrow("high surrogate not followed by low surrogate");
    expect(() => canonicalizeString("\uDFFF")).toThrow("lone low surrogate");
    expect(canonicalizeString("􏿿")).toBe('"􏿿"');
    expect(canonicalizeString("")).toBe('""');
  });
});

describe("hasRepeatedKey", () => {
  it.each([
    ['{"a":1,"a":2}', true], ['{"a":1,"\\u0061":2}', true], ['[{"x":{"b":[1],"c":2,"b" : 3}}]', true],
    ['{"__proto__":1,"__proto__":2}', true],
    ['{"a":1,"b":{"a":1},"c":[{"a":1},{"a":1}]}', false], ['{"a":"a","b":"a\\":","c":["a","a"]}', false],
    ['{"a":"{\\"a\\":1}","A":1}', false], ['"a"', false], ["[]", false]
  ])("%s: %s", (text, repeated) => { JSON.parse(text); expect(hasRepeatedKey(text)).toBe(repeated); });

  it("reads every string to its end", () => {
    for (const s of ["", "\\", "\\\\", '"', '\\"', '\\\\"', '"\\', '":', '{"a":1,"a":2}', "\\\\\\"]) {
      expect(hasRepeatedKey(JSON.stringify({ [s]: s, b: [s, { [s]: s }] })), s).toBe(false);
      expect(hasRepeatedKey(`{${JSON.stringify(s)}\n:1,"x":${JSON.stringify(s)},${JSON.stringify(s)}:2}`), s).toBe(true);
    }
  });

  it("reads long strings in linear time", () => {
    expect(hasRepeatedKey(JSON.stringify({ a: "\n".repeat(4_000_000), b: "\\".repeat(2_000_000) }))).toBe(false);
    expect(hasRepeatedKey(JSON.stringify({ a: "x\\\"".repeat(1_000_000), b: "y".repeat(4_000_000) }))).toBe(false);
  });
});
