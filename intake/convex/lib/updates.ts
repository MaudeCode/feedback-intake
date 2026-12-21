"use node";

import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import type { Doc } from "../_generated/dataModel";

const suite = new CipherSuite({
  kem: new DhkemP256HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes256Gcm(),
});

/** Seal one update using the current receipt lookup and the publisher's active key.
 * The publisher must recheck the receipt and revision when committing to the feed.
 */
export async function sealFeedbackUpdate(
  receipt: Pick<Doc<"feedbackFollows">, "appSlug" | "publicKey" | "inbox" | "expiresAt"> | null,
  publisher: { keyId: string; key: CryptoKeyPair },
  update: { previousRevision: number; revision: number; payload: Uint8Array; padded?: boolean },
  now: number,
) {
  if (!receipt?.inbox || receipt.expiresAt <= now) return null;
  const { previousRevision, revision, payload } = update;
  if (
    !Number.isSafeInteger(previousRevision) ||
    previousRevision < 0 ||
    !Number.isSafeInteger(revision) ||
    revision <= previousRevision ||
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
  if (update.padded && message.length > 3056) throw new Error("Update exceeds feed budget");
  const plaintext = Buffer.from(update.padded ? message.padEnd(3056) : message);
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
