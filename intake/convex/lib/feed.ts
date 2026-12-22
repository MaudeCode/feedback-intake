import { v } from "convex/values";
import type { Doc } from "../_generated/dataModel";
import type { QueryCtx } from "../_generated/server";
import { base64ToBytes, sha256Bytes } from "./crypto";

// The v1 whole-feed snapshot: one transaction, eight pages of 16 for Xenon 1.8.0.
export const capacity = 128;
export const pageSize = 16;
// Every bucket page carries exactly this many envelopes, real and dummy.
export const slots = 64;
// A bucket rarely holds more than 40 real receipts; reads stop well above that.
const bucketReadLimit = 4 * slots;
// Follows read to estimate the population, in bucket-key order.
const sample = 256;
export const maximumDepth = 24;

export const envelope = v.object({
  version: v.literal(1),
  keyId: v.string(),
  enc: v.string(),
  ciphertext: v.string(),
});
// The v1 whole-feed entry, sealed at the v1 snapshot's generation.
export const publication = v.object({
  slot: v.number(),
  state: v.string(),
  validUntil: v.number(),
  envelope,
});
// The bucket entry, kept apart so v1 pages never mix revisions.
export const bucketPublication = v.object({
  generation: v.number(),
  state: v.string(),
  validUntil: v.number(),
  envelope,
});
// A bucket is named by the leading bits of its receipts' bucket key, as `0`/`1` text.
export const bucket = v.string();

export function validEnvelope(e: { keyId: string; enc: string; ciphertext: string }) {
  return (
    /^[A-Za-z0-9_-]{1,32}$/u.test(e.keyId) &&
    /^[A-Za-z0-9+/]{87}=$/u.test(e.enc) &&
    /^[A-Za-z0-9+/]{4096}$/u.test(e.ciphertext)
  );
}

export const validBucket = (prefix: string) =>
  prefix.length <= maximumDepth && /^[01]*$/u.test(prefix);

/** First 32 bits of SHA-256 over the receipt's raw public key; a bucket is a prefix of it. */
export async function bucketKey(publicKey: string) {
  return new DataView((await sha256Bytes(base64ToBytes(publicKey)!)).buffer).getUint32(0);
}

/** Grows the depth once the mean bucket passes 40 receipts, back to about 32. Never shrinks. */
export function depthFor(population: number, current: number) {
  if (population <= 40 * 2 ** current) return current;
  return Math.min(maximumDepth, Math.ceil(Math.log2(population / 32)));
}

/** Estimates the active population from the lowest bucket keys, so the read stays bounded. */
export async function targetDepth(ctx: Pick<QueryCtx, "db">, appSlug: string, now: number) {
  const head = await feedHead(ctx, appSlug);
  const rows = await ctx.db
    .query("feedbackFollows")
    .withIndex("by_app_bucket", (q) => q.eq("appSlug", appSlug).gte("bucket", 0))
    .filter((q) => q.gt(q.field("expiresAt"), now))
    .take(sample + 1);
  const population =
    rows.length <= sample ? rows.length : (sample * 2 ** 32) / (rows[sample].bucket! + 1);
  return depthFor(population, head?.depth ?? 0);
}

export function feedHead(ctx: Pick<QueryCtx, "db">, appSlug: string) {
  return ctx.db
    .query("feedbackFeeds")
    .withIndex("by_app", (q) => q.eq("appSlug", appSlug))
    .unique();
}

export function activeFollows(ctx: Pick<QueryCtx, "db">, appSlug: string, now: number) {
  return ctx.db
    .query("feedbackFollows")
    .withIndex("by_app_expiry", (q) => q.eq("appSlug", appSlug).gt("expiresAt", now))
    .take(capacity + 1);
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

/** Live bucket envelopes. */
export function published(rows: Doc<"feedbackFollows">[], now: number) {
  return rows.flatMap(({ bucketPublication: p }) => (p && p.validUntil > now ? [p.envelope] : []));
}
