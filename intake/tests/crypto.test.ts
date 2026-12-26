import { createHash, createHmac } from "node:crypto";
import { afterEach, expect, it, vi } from "vitest";

import { hmacSha256Hex, sha256Bytes } from "../convex/lib/crypto";

afterEach(() => {
  vi.restoreAllMocks();
});

it.each([
  ["full array", new Uint8Array([0, 128, 255])],
  ["offset view", new Uint8Array([42, 0, 128, 255, 99]).subarray(1, 4)],
] as const)("hashes exactly the %s without copying its bytes", async (_, bytes) => {
  const digest = vi.spyOn(crypto.subtle, "digest");
  const sign = vi.spyOn(crypto.subtle, "sign");
  expect(Buffer.from(await sha256Bytes(bytes))).toEqual(
    createHash("sha256").update(bytes).digest(),
  );
  expect(await hmacSha256Hex("key", bytes)).toBe(
    createHmac("sha256", "key").update(bytes).digest("hex"),
  );
  for (const input of [digest.mock.lastCall?.[1], sign.mock.lastCall?.[2]]) {
    expect.soft(ArrayBuffer.isView(input) && input.buffer === bytes.buffer).toBe(true);
  }
});
