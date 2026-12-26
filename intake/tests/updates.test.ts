import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import { createECDH } from "node:crypto";
import { expect, it } from "vitest";
import { appIdPattern } from "../convex/lib/apps";
import * as convex from "../convex/lib/feed";
import * as publisher from "../publisher/contract";
import { dummyFeedbackUpdate, sealFeedbackUpdate } from "../publisher/updates";
import feed from "./feed-v1.json";
import fixture from "./update-v1.json";

const suite = new CipherSuite({
  kem: new DhkemP256HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes256Gcm(),
});
const pair = (n: number) => suite.kem.deriveKeyPair(new Uint8Array(32).fill(n));

it("keeps the publisher and Convex feed wire contracts in sync", () => {
  expect(publisher.appIdPattern).toEqual(appIdPattern);
  expect(publisher.keyIdPattern).toEqual(convex.keyIdPattern);
  expect(publisher.slots).toBe(convex.slots);
  expect(publisher.maximumDepth).toBe(convex.maximumDepth);
  expect(publisher.maxCursorLength).toBe(convex.maxCursorLength);
  expect(publisher.neverExpires).toBe(convex.neverExpires);
  expect(publisher.paddedPlaintextBytes).toBe(convex.paddedPlaintextBytes);
  expect(publisher.ciphertextBytes).toBe(convex.ciphertextBytes);
  expect(Buffer.alloc(publisher.ciphertextBytes).toString("base64").length).toBe(
    convex.ciphertextBase64Length,
  );
});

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
  const update = { revision: 7, payload: Buffer.from("ok") };
  const sealed = await sealFeedbackUpdate(receipt, key, update, 99);
  expect(sealed).toMatchObject({ version: 1, keyId: "next" });
  const open = (senderPublicKey: CryptoKey) =>
    suite.open(
      { recipientKey: recipient, senderPublicKey, info, enc: Buffer.from(sealed!.enc, "base64") },
      Buffer.from(sealed!.ciphertext, "base64"),
    );
  expect(Buffer.from(await open(publisher.publicKey)).toString()).toBe(
    message.toString().padEnd(3056),
  );
  await expect(open((await pair(4)).publicKey)).rejects.toThrow();
  expect(await sealFeedbackUpdate(null, key, update, 99)).toBeNull();
  expect(await sealFeedbackUpdate(receipt, key, update, 100)).toBeNull();
  for (const revision of [0, 1.5, 0x100000000])
    await expect(sealFeedbackUpdate(receipt, key, { ...update, revision }, 99)).rejects.toThrow(
      "Invalid feedback update",
    );
  await expect(
    sealFeedbackUpdate(receipt, key, { revision: 0xffffffff, payload: Buffer.alloc(2300) }, 99),
  ).rejects.toThrow("Update exceeds feed budget");
});

it("pads with dummies shaped exactly like a padded sealed update", async () => {
  const recipient = await pair(1);
  const receipt = {
    appSlug: "xenon",
    publicKey: Buffer.from(await suite.kem.serializePublicKey(recipient.publicKey)).toString(
      "base64url",
    ),
    expiresAt: 100,
    inbox: { ticketId: "1", kanvilProjectId: "project" },
  };
  const update = { revision: 1, payload: Buffer.from("ok") };
  const real = (await sealFeedbackUpdate(
    receipt,
    { keyId: "next", key: await pair(2) },
    update,
    99,
  ))!;
  const dummy = await dummyFeedbackUpdate("next");
  const shape = (e: typeof real) => ({ ...e, enc: e.enc.length, ciphertext: e.ciphertext.length });
  expect(shape(dummy)).toEqual(shape(real));
  await suite.kem.deserializePublicKey(Buffer.from(dummy.enc, "base64"));
  expect(dummy.enc).not.toBe((await dummyFeedbackUpdate("next")).enc);
});

it("derives the shared fixture's bucket prefixes from each receipt's raw public key", async () => {
  const prefixes = await Promise.all(
    feed.keys.map(async (key) => {
      const ecdh = createECDH("prime256v1");
      ecdh.setPrivateKey(Buffer.from(key, "base64"));
      const bits = (await convex.bucketKey(ecdh.getPublicKey().toString("base64url"))).toString(2);
      return bits.padStart(32, "0").slice(0, convex.maximumDepth);
    }),
  );
  expect(prefixes).toEqual(feed.prefixes);
});
