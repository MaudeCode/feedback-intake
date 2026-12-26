const encoder = new TextEncoder();

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

/** Accepts either base64 alphabet, padded or not; `null` for anything else. */
export function base64ToBytes(value: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[A-Za-z0-9+/_-]*={0,2}$/u.test(value)) return null;
  const normalized = value.replace(/=+$/u, "").replaceAll("-", "+").replaceAll("_", "/");
  try {
    return Uint8Array.from(
      atob(normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=")),
      (character) => character.charCodeAt(0),
    );
  } catch {
    return null;
  }
}

export function randomToken(byteCount = 32): string {
  const bytes = new Uint8Array(byteCount);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

function toBufferSource(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return bytes.buffer instanceof ArrayBuffer
    ? new Uint8Array(bytes.buffer, bytes.byteOffset, bytes.byteLength)
    : new Uint8Array(bytes);
}

export async function sha256Bytes(value: string | Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const bytes = typeof value === "string" ? encoder.encode(value) : toBufferSource(value);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

export async function sha256(value: string | Uint8Array): Promise<string> {
  return bytesToBase64Url(await sha256Bytes(value));
}

export const sha256HexPattern = /^[0-9a-f]{64}$/u;

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/** Lowercase hex, the form `shasum -a 256` prints for operator-provisioned secrets. */
export async function sha256Hex(value: string | Uint8Array): Promise<string> {
  return bytesToHex(await sha256Bytes(value));
}

export async function verifySha256Token(
  token: string | null | undefined,
  expectedHash: string | undefined,
): Promise<boolean> {
  const expected = expectedHash?.trim().toLowerCase();
  if (!token || !expected || !sha256HexPattern.test(expected)) return false;
  return timingSafeEqual(await sha256Hex(token), expected);
}

/** Lowercase hex HMAC-SHA256 using Web Crypto. */
export async function hmacSha256Hex(secret: string, data: Uint8Array): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, toBufferSource(data)));
  return bytesToHex(signature);
}

export function timingSafeEqual(left: string, right: string): boolean {
  const length = Math.max(left.length, right.length);
  let difference = left.length ^ right.length;
  for (let index = 0; index < length; index += 1) {
    difference |= (left.charCodeAt(index) || 0) ^ (right.charCodeAt(index) || 0);
  }
  return difference === 0;
}

export function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  let difference = left.length ^ right.length;
  for (let index = 0; index < Math.max(left.length, right.length); index += 1) {
    difference |= (left[index] ?? 0) ^ (right[index] ?? 0);
  }
  return difference === 0;
}

export function concatBytes(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const joined = new Uint8Array(parts.reduce((total, part) => total + part.length, 0));
  let offset = 0;
  for (const part of parts) {
    joined.set(part, offset);
    offset += part.length;
  }
  return joined;
}
