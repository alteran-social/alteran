import { describe, expect, it } from "bun:test";
import { assertImportedValueSafe } from "../src/services/space/migration/repo-import";

describe("assertImportedValueSafe", () => {
  it("accepts nested plain records, arrays and bytes", () => {
    expect(() =>
      assertImportedValueSafe({ text: "ok", list: [1, { bytes: new Uint8Array([1]) }] }, 8)
    ).not.toThrow();
  });

  it("rejects an own __proto__ property", () => {
    const record: Record<string, unknown> = { safe: "ok" };
    Object.defineProperty(record, "__proto__", {
      value: { polluted: true },
      enumerable: true,
      writable: true,
      configurable: true,
    });
    expect(() => assertImportedValueSafe(record, 8)).toThrow(/__proto__/);
  });

  it("rejects objects with a non-plain prototype", () => {
    expect(() => assertImportedValueSafe({ nested: new Map() }, 8)).toThrow(/non-plain object/);
  });

  it("rejects values nested deeper than the limit", () => {
    expect(() => assertImportedValueSafe({ a: { b: { c: {} } } }, 2)).toThrow(/nesting depth/);
  });
});
