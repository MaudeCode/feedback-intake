import { v } from "convex/values";

import type { Doc } from "./_generated/dataModel";
import {
  internalMutation,
  internalQuery,
  type MutationCtx,
  type QueryCtx,
} from "./_generated/server";
import { timingSafeEqual } from "./lib/crypto";
import { attachmentTypeValidator } from "./lib/feedback";
import { addStoredBytes, attachmentsOf, diagnosticChunks } from "./lib/storage";

const uploadRefusalValidator = v.union(
  v.object({ status: v.literal("unauthorized") }),
  v.object({ status: v.literal("expired") }),
);

async function attachmentAt(ctx: { db: QueryCtx["db"] }, reportId: string, index: number) {
  const id = ctx.db.normalizeId("feedbackReports", reportId);
  return (
    id &&
    (await ctx.db
      .query("feedbackAttachments")
      .withIndex("by_report_id_and_index", (query) => query.eq("reportId", id).eq("index", index))
      .unique())
  );
}

const uploadTargetArgs = {
  appSlug: v.string(),
  reportId: v.string(),
  index: v.number(),
  tokenHash: v.string(),
  now: v.number(),
};

async function uploadTarget(
  ctx: { db: QueryCtx["db"] },
  args: { appSlug: string; reportId: string; index: number; tokenHash: string; now: number },
): Promise<Doc<"feedbackAttachments"> | "unauthorized" | "expired"> {
  const attachment = await attachmentAt(ctx, args.reportId, args.index);
  if (
    !attachment ||
    attachment.appSlug !== args.appSlug ||
    attachment.status !== "awaiting" ||
    !attachment.tokenHash ||
    !timingSafeEqual(attachment.tokenHash, args.tokenHash)
  ) {
    return "unauthorized";
  }
  return (attachment.uploadExpiresAt ?? 0) > args.now ? attachment : "expired";
}

export const uploadSlot = internalQuery({
  args: uploadTargetArgs,
  returns: v.union(
    v.object({
      status: v.literal("ok"),
      contentType: attachmentTypeValidator,
      bytes: v.number(),
      sha256: v.string(),
    }),
    uploadRefusalValidator,
  ),
  handler: async (ctx, args) => {
    const target = await uploadTarget(ctx, args);
    if (typeof target === "string") return { status: target };
    return {
      status: "ok" as const,
      contentType: target.contentType,
      bytes: target.bytes,
      sha256: target.sha256,
    };
  },
});

export const recordUpload = internalMutation({
  args: { ...uploadTargetArgs, storageId: v.id("_storage") },
  returns: v.union(v.object({ status: v.literal("stored") }), uploadRefusalValidator),
  handler: async (ctx, args) => {
    const target = await uploadTarget(ctx, args);
    if (typeof target === "string") return { status: target };
    await ctx.db.patch(target._id, {
      status: "stored",
      storageId: args.storageId,
      tokenHash: undefined,
    });
    await addStoredBytes(ctx, target.bytes);
    const awaiting = (await attachmentsOf(ctx, target.reportId)).some(
      (item) => item.status === "awaiting",
    );
    const report = await ctx.db.get(target.reportId);
    if (!awaiting && report?.status === "uploading")
      await ctx.db.patch(report._id, { status: "pending" });
    return { status: "stored" as const };
  },
});

export async function finishUploads(ctx: MutationCtx, report: Doc<"feedbackReports"> | null) {
  if (report?.status !== "uploading") return;
  for (const attachment of await attachmentsOf(ctx, report._id)) {
    if (attachment.status === "awaiting") {
      await ctx.db.patch(attachment._id, { status: "missing", tokenHash: undefined });
    }
  }
  await ctx.db.patch(report._id, { status: "pending" });
}

export const closeUploads = internalMutation({
  args: { reportId: v.id("feedbackReports") },
  returns: v.null(),
  handler: async (ctx, args) => {
    await finishUploads(ctx, await ctx.db.get(args.reportId));
    return null;
  },
});

export const storedAttachment = internalQuery({
  args: { reportId: v.string(), index: v.number() },
  returns: v.union(v.null(), v.id("_storage")),
  handler: async (ctx, args) => {
    return (await attachmentAt(ctx, args.reportId, args.index))?.storageId ?? null;
  },
});

export const storedCrashLog = internalQuery({
  args: { reportId: v.string() },
  returns: v.union(v.null(), v.id("_storage")),
  handler: async (ctx, { reportId }) => {
    const id = ctx.db.normalizeId("feedbackReports", reportId);
    const report = id ? await ctx.db.get(id) : null;
    if (report?.status !== "pending" || !report.crashLogStorageId) return null;
    return report.crashLogStorageId;
  },
});

export const getDiagnosticReports = internalQuery({
  args: { reportId: v.string() },
  returns: v.array(v.bytes()),
  handler: async (ctx, { reportId }) => {
    const id = ctx.db.normalizeId("feedbackReports", reportId);
    const report = id ? await ctx.db.get(id) : null;
    if (report?.status !== "pending" || !report.hasDiagnosticReports) return [];
    const chunks = await diagnosticChunks(ctx, report._id).collect();
    // An expiry batch may have already removed the start of this JSON payload.
    return chunks[0]?.index === 0 ? chunks.map((chunk) => chunk.bytes) : [];
  },
});
