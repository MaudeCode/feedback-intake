import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import { expect, it } from "vitest";
import { sealFeedbackUpdate } from "../convex/lib/updates";
import fixture from "./update-v1.json";

const suite = new CipherSuite({
  kem: new DhkemP256HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes256Gcm(),
});
const pair = (n: number) => suite.kem.deriveKeyPair(new Uint8Array(32).fill(n));

it("reproduces the CryptoKit v1 fixture and opens a fresh authenticated update", async () => {
  const recipient = await pair(1),
    publisher = await pair(2);
  const info = Buffer.from("feedback-update/v1\nxenon\nnext");
  const message = Buffer.from('{"revision":7,"payload":"b2s="}');
  const recipientPublicKey = recipient.publicKey;
  // Fixed ephemeral key material is confined to reproducing the public test vector.
  const vector = await suite.seal(
    { recipientPublicKey, senderKey: publisher, info, ekm: new Uint8Array(32).fill(3) },
    message,
  );
  const b64 = (bytes: ArrayBufferLike) => Buffer.from(bytes).toString("base64");
  expect({
    recipientPrivate: b64(await suite.kem.serializePrivateKey(recipient.privateKey)),
    publisher: b64(await suite.kem.serializePublicKey(publisher.publicKey)),
    envelope: { version: 1, keyId: "next", enc: b64(vector.enc), ciphertext: b64(vector.ct) },
  }).toEqual(fixture);
  const receipt = {
    appSlug: "xenon",
    publicKey: Buffer.from(await suite.kem.serializePublicKey(recipientPublicKey)).toString(
      "base64url",
    ),
    expiresAt: 100,
    inbox: { ticketId: "1", kanvilProjectId: "project" },
  };
  const key = { keyId: "next", key: publisher };
  const update = { previousRevision: 6, revision: 7, payload: Buffer.from("ok") };
  const sealed = await sealFeedbackUpdate(receipt, key, update, 99);
  expect(sealed).toMatchObject({ version: 1, keyId: "next" });
  const open = (senderPublicKey: CryptoKey) =>
    suite.open(
      { recipientKey: recipient, senderPublicKey, info, enc: Buffer.from(sealed!.enc, "base64") },
      Buffer.from(sealed!.ciphertext, "base64"),
    );
  expect(Buffer.from(await open(publisher.publicKey))).toEqual(message);
  await expect(open((await pair(4)).publicKey)).rejects.toThrow();
  expect(await sealFeedbackUpdate(null, key, update, 99)).toBeNull();
  expect(await sealFeedbackUpdate(receipt, key, update, 100)).toBeNull();
  for (const revision of [6, 0x100000000])
    await expect(sealFeedbackUpdate(receipt, key, { ...update, revision }, 99)).rejects.toThrow(
      "Invalid feedback update",
    );
});
