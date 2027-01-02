import { v } from "convex/values";
import type { Doc } from "../_generated/dataModel";
import type { MutationCtx, QueryCtx } from "../_generated/server";
import { depthFor } from "../../publisher/contract";
import { base64ToBytes, sha256, sha256Bytes } from "./crypto";

// Every bucket page carries exactly this many envelopes, real and dummy.
export const slots = 64;
export const maximumDepth = 24;
export const maxCursorLength = 1024;
export const neverExpires = Number.MAX_SAFE_INTEGER;
export const keyIdPattern = /^[A-Za-z0-9_-]{1,32}$/u;
export const paddedPlaintextBytes = 3056;
export const ciphertextBytes = paddedPlaintextBytes + 16; // AES-GCM tag
export const ciphertextBase64Length = (ciphertextBytes / 3) * 4;

// A bucket rarely holds more than 40 real receipts; reads stop well above that.
const bucketReadLimit = 4 * slots;
// Follows read to estimate the population, in bucket-key order.
const sample = 256;

export const envelope = v.object({
  version: v.literal(1),
  keyId: v.string(),
  enc: v.string(),
  ciphertext: v.string(),
});
// A receipt's entry, sealed at the generation of its bucket's commit.
export const bucketPublication = v.object({
  generation: v.number(),
  state: v.string(),
  validUntil: v.number(),
  envelope,
});
// The publisher's ECDSA signature over a feed's depth at `generation`. Readers verify it; intake
// cannot, because it holds no publisher pin.
export const depthSignature = v.object({ keyId: v.string(), signature: v.string() });
export const signedDepth = v.object({
  depth: v.number(),
  generation: v.number(),
  ...depthSignature.fields,
});
// A bucket is named by the leading bits of its receipts' bucket key, as `0`/`1` text.
export const bucket = v.string();

export function validEnvelope(e: { keyId: string; enc: string; ciphertext: string }) {
  return (
    keyIdPattern.test(e.keyId) &&
    /^[A-Za-z0-9+/]{87}=$/u.test(e.enc) &&
    e.ciphertext.length === ciphertextBase64Length &&
    /^[A-Za-z0-9+/]+$/u.test(e.ciphertext)
  );
}

export const validDepthSignature = (signature: string) => /^[A-Za-z0-9+/]{86}==$/u.test(signature);

export const validBucket = (prefix: string) =>
  prefix.length <= maximumDepth && /^[01]*$/u.test(prefix);

/** First 32 bits of SHA-256 over the receipt's raw public key; a bucket is a prefix of it. */
export async function bucketKey(publicKey: string) {
  return new DataView((await sha256Bytes(base64ToBytes(publicKey)!)).buffer).getUint32(0);
}

/** Estimates the active population from the lowest bucket keys, so the read stays bounded. */
export async function targetDepth(
  ctx: Pick<QueryCtx, "db">,
  appSlug: string,
  now: number,
  current: number,
) {
  const rows = await ctx.db
    .query("feedbackFollows")
    .withIndex("by_app_bucket", (q) => q.eq("appSlug", appSlug))
    .filter((q) => q.gt(q.field("expiresAt"), now))
    .take(sample + 1);
  const population =
    rows.length <= sample ? rows.length : (sample * 2 ** 32) / (rows[sample].bucket + 1);
  return depthFor(population, current);
}

export function feedHead(ctx: Pick<QueryCtx, "db">, appSlug: string) {
  return ctx.db
    .query("feedbackFeeds")
    .withIndex("by_app", (q) => q.eq("appSlug", appSlug))
    .unique();
}

export function storedBucket(ctx: Pick<QueryCtx, "db">, appSlug: string, prefix: string) {
  return ctx.db
    .query("feedbackBuckets")
    .withIndex("by_bucket", (q) =>
      q.eq("appSlug", appSlug).eq("depth", prefix.length).eq("prefix", prefix),
    )
    .unique();
}

export async function invalidateBucket(ctx: MutationCtx, appSlug: string, key: number) {
  const head = await feedHead(ctx, appSlug);
  if (!head) return;
  const prefix = key
    .toString(2)
    .padStart(32, "0")
    .slice(0, head.depth ?? 0);
  const doc = await storedBucket(ctx, appSlug, prefix);
  if (doc?.pageEtag) await ctx.db.patch(doc._id, { pageEtag: undefined });
}

export async function deleteFollow(ctx: MutationCtx, follow: Doc<"feedbackFollows">) {
  await invalidateBucket(ctx, follow.appSlug, follow.bucket);
  await ctx.db.delete(follow._id);
}

export function bucketFollows(
  ctx: Pick<QueryCtx, "db">,
  appSlug: string,
  prefix: string,
  now: number,
) {
  const width = 2 ** (32 - prefix.length);
  const start = prefix ? parseInt(prefix, 2) * width : 0;
  return ctx.db
    .query("feedbackFollows")
    .withIndex("by_app_bucket", (q) =>
      q
        .eq("appSlug", appSlug)
        .gte("bucket", start)
        .lt("bucket", start + width),
    )
    .filter((q) => q.gt(q.field("expiresAt"), now))
    .take(bucketReadLimit);
}

/** The same padded, ordered page for the commit validator and the full GET. */
export function bucketBody(
  bucket: string,
  rows: Doc<"feedbackFollows">[],
  dummies: Doc<"feedbackBucketPadding">["dummies"],
  now: number,
) {
  const real = rows.flatMap(({ bucketPublication: p }) =>
    p && p.validUntil > now ? [p.envelope] : [],
  );
  // `enc` is ephemeral, so this order changes on every reseal and a slot tracks nothing.
  const envelopes = [...real, ...dummies.slice(real.length)].sort((a, b) =>
    a.enc < b.enc ? -1 : 1,
  );
  return { bucket, envelopes };
}

export async function feedEtag(text: string) {
  return '"' + (await sha256(text)) + '"';
}
