import { v } from "convex/values";
import type { QueryCtx } from "../_generated/server";

// One atomic snapshot fits under the transaction, HTTP and device work limits.
export const capacity = 128;
export const pageSize = 16;
export const envelope = v.object({
  version: v.literal(1),
  keyId: v.string(),
  enc: v.string(),
  ciphertext: v.string(),
});
export const publication = v.object({
  slot: v.number(),
  state: v.string(),
  validUntil: v.number(),
  envelope,
});

export function activeFollows(ctx: Pick<QueryCtx, "db">, appSlug: string, now: number) {
  return ctx.db
    .query("feedbackFollows")
    .withIndex("by_app_expiry", (q) => q.eq("appSlug", appSlug).gt("expiresAt", now))
    .take(capacity + 1);
}
