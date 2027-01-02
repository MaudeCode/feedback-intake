import { appEnvName, configuredApps } from "./apps";
import {
  base64ToBytes,
  bytesEqual,
  bytesToBase64Url,
  bytesToHex,
  concatBytes,
  sha256Bytes,
} from "./crypto";

/**
 * One-time report tokens: RFC 9578 token type 2, blind RSA (2048-bit), RSABSSA-SHA384-PSS-Deterministic.
 * The issuer signs a message it cannot read, so a spent token cannot be matched to its issuance.
 */

export const maximumTokenBatch = 10;
const tokenType = Uint8Array.of(0x00, 0x02);
const signatureBytes = 256;
const inputBytes = 98;

// RFC 9578 section 6.5: an id-RSASSA-PSS SubjectPublicKeyInfo (SHA-384, MGF1-SHA-384, 48-byte salt)
// around a 2048-bit modulus and the exponent 65537.
const publicKeyPrefix = base64ToBytes(
  "MIIBUjA9BgkqhkiG9w0BAQowMKANMAsGCWCGSAFlAwQCAqEaMBgGCSqGSIb3DQEBCDALBglghkgBZQMEAgKiAwIBMAOCAQ8AMIIBCgKCAQEA",
)!;
const publicExponent = Uint8Array.of(0x02, 0x03, 0x01, 0x00, 0x01);

export type TokenIssuer = {
  /** SHA-256 of `publicKey`, base64url. */
  keyId: string;
  publicKey: Uint8Array<ArrayBuffer>;
  privateKey: Uint8Array<ArrayBuffer>;
  modulus: Uint8Array;
  verifier: CryptoKey;
};

const pss = { name: "RSA-PSS", hash: "SHA-384" };

async function tokenIssuer(encoded: string): Promise<TokenIssuer> {
  const privateKey = base64ToBytes(encoded);
  if (!privateKey) throw new Error("token_issuer_key");
  const key = await crypto.subtle.importKey("pkcs8", privateKey, pss, true, ["sign"]);
  const { n, e } = await crypto.subtle.exportKey("jwk", key);
  const modulus = base64ToBytes(n ?? "");
  if (modulus?.length !== signatureBytes || e !== "AQAB") throw new Error("token_issuer_key");
  const publicKey = concatBytes(publicKeyPrefix, modulus, publicExponent);
  return {
    keyId: bytesToBase64Url(await sha256Bytes(publicKey)),
    publicKey,
    privateKey,
    modulus,
    verifier: await crypto.subtle.importKey("jwk", { kty: "RSA", n, e }, pss, false, ["verify"]),
  };
}

function configuredKeys(appSlug: string): string[] {
  const raw = process.env[appEnvName("FEEDBACK_TOKEN_ISSUER_KEYS", appSlug)]?.trim();
  return raw ? raw.split(/\s+/u) : [];
}

/**
 * The app's issuer keys: base64 PKCS #8 keys separated by whitespace in `FEEDBACK_TOKEN_ISSUER_KEYS_<APP>`.
 * Each listed key issues and is accepted, so removing one ends both. A malformed or shared key throws.
 */
export async function tokenIssuers(appSlug: string): Promise<TokenIssuer[]> {
  const keys = configuredKeys(appSlug);
  // A blinded message hides which app it names, so a shared key would sign one app's installs tokens for the
  // other. App IDs that differ only in `-` and `_` read the same variable and share its keys too.
  for (const { appId } of configuredApps().values()) {
    if (appId !== appSlug && configuredKeys(appId).some((key) => keys.includes(key)))
      throw new Error("token_issuer_key_shared");
  }
  return await Promise.all(keys.map(tokenIssuer));
}

/** SHA-256 of the app's constant RFC 9577 TokenChallenge, which keeps one app's tokens out of another. */
export async function tokenChallengeDigest(appSlug: string) {
  const field = (text: string) => {
    const bytes = new TextEncoder().encode(text);
    return concatBytes(Uint8Array.of(0, bytes.length), bytes);
  };
  return await sha256Bytes(
    // The single zero byte is an empty redemption context.
    concatBytes(tokenType, field("feedback-intake"), Uint8Array.of(0), field(appSlug)),
  );
}

/** A blinded message is one modulus-sized integer below the modulus. */
export function isBlindedMessage(issuer: TokenIssuer, message: Uint8Array): boolean {
  return message.length === signatureBytes && bytesToHex(message) < bytesToHex(issuer.modulus);
}

/** The issuer and nonce of a token one of `issuers` signed for this challenge; `null` for anything else. */
export async function verifyToken(
  value: string,
  issuers: readonly TokenIssuer[],
  challengeDigest: Uint8Array,
): Promise<{ issuerKeyId: string; nonce: string } | null> {
  const token = base64ToBytes(value);
  if (
    token?.length !== inputBytes + signatureBytes ||
    !bytesEqual(token.subarray(0, 2), tokenType) ||
    !bytesEqual(token.subarray(34, 66), challengeDigest)
  )
    return null;
  const issuerKeyId = bytesToBase64Url(token.subarray(66, inputBytes));
  const issuer = issuers.find(({ keyId }) => keyId === issuerKeyId);
  const valid =
    issuer &&
    (await crypto.subtle.verify(
      { name: "RSA-PSS", saltLength: 48 },
      issuer.verifier,
      token.subarray(inputBytes),
      token.subarray(0, inputBytes),
    ));
  return valid ? { issuerKeyId, nonce: bytesToBase64Url(token.subarray(2, 34)) } : null;
}
