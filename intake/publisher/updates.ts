import { randomBytes } from "node:crypto";
import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";

export const slots = 64;
const plaintextBytes = 3056;

type Receipt = {
  appSlug: string;
  publicKey: string;
  inbox?: { ticketId: string; kanvilProjectId: string };
  expiresAt: number;
};

const suite = new CipherSuite({
  kem: new DhkemP256HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes256Gcm(),
});

/** Seal one update using the current receipt lookup and the publisher's active key.
 * The publisher must recheck the receipt and revision when committing to the feed.
 */
export async function sealFeedbackUpdate(
  receipt: Receipt | null,
  publisher: { keyId: string; key: CryptoKeyPair },
  update: { revision: number; payload: Uint8Array },
  now: number,
) {
  if (!receipt?.inbox || receipt.expiresAt <= now) return null;
  const { revision, payload } = update;
  if (
    !Number.isSafeInteger(revision) ||
    revision < 1 ||
    revision > 0xffffffff ||
    payload.length > 4096 ||
    !/^[A-Za-z0-9_-]{1,32}$/u.test(publisher.keyId) ||
    !publisher.key?.privateKey
  )
    throw new Error("Invalid feedback update");
  const recipientPublicKey = await suite.kem.deserializePublicKey(
    Buffer.from(receipt.publicKey, "base64url"),
  );
  const info = Buffer.from(`feedback-update/v1\n${receipt.appSlug}\n${publisher.keyId}`);
  const message = JSON.stringify({ revision, payload: Buffer.from(payload).toString("base64") });
  // ASCII JSON whitespace keeps v1 readable and hides revision and history lengths.
  if (message.length > plaintextBytes) throw new Error("Update exceeds feed budget");
  const plaintext = Buffer.from(message.padEnd(plaintextBytes));
  const { enc, ct } = await suite.seal(
    { recipientPublicKey, senderKey: publisher.key, info },
    plaintext,
  );
  return {
    version: 1,
    keyId: publisher.keyId,
    enc: Buffer.from(enc).toString("base64"),
    ciphertext: Buffer.from(ct).toString("base64"),
  };
}

/** A padding envelope no reader can tell from a sealed update: a fresh P-256 `enc` and random bytes. */
export async function dummyFeedbackUpdate(keyId: string) {
  const { publicKey } = await suite.kem.generateKeyPair();
  return {
    version: 1 as const,
    keyId,
    enc: Buffer.from(await suite.kem.serializePublicKey(publicKey)).toString("base64"),
    // Include the 16-byte AES-GCM tag.
    ciphertext: randomBytes(plaintextBytes + 16).toString("base64"),
  };
}
