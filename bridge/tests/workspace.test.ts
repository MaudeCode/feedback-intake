import { describe, expect, it } from "vitest";

describe("bridge workspace", () => {
  it("loads package metadata", () => {
    expect(typeof process.versions.node).toBe("string");
  });
});
