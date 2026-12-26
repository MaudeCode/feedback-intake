// The bridge image ships only publisher modules. updates.test.ts checks parity with Convex.
export const slots = 64;
export const maximumDepth = 24;
export const maxSignalBuckets = 512;
export const maxCursorLength = 1024;
export const neverExpires = Number.MAX_SAFE_INTEGER;
export const appIdPattern = /^[a-z0-9][a-z0-9_-]{0,63}$/u;
export const keyIdPattern = /^[A-Za-z0-9_-]{1,32}$/u;
export const paddedPlaintextBytes = 3056;
export const ciphertextBytes = paddedPlaintextBytes + 16; // AES-GCM tag

export function validObservedAt(observedAt: number, previous: number, now: number) {
  return (
    Number.isSafeInteger(observedAt) && observedAt >= previous && observedAt <= now + 5 * 60_000
  );
}
