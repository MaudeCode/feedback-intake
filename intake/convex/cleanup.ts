import { v } from "convex/values";

import { internal } from "./_generated/api";
import { internalMutation } from "./_generated/server";
import { deleteAttachments, deleteBlob, deleteCrashLog, deleteDiagnosticReports } from "./feedback";
import { longestBudgetWindowMs } from "./lib/budget";

const batchSize = 100;
const day = 24 * 60 * 60 * 1_000;

export const prune = internalMutation({
  args: {},
  returns: v.object({ deleted: v.number() }),
  handler: async (ctx) => {
    const now = Date.now();
    const [
      challenges,
      deliveredReports,
      pendingReports,
      staleAttachments,
      staleDiagChunks,
      rateLimits,
      cleanedTestFlight,
      rejectedTestFlight,
    ] = await Promise.all([
      ctx.db
        .query("attestChallenges")
        .withIndex("by_expires_at", (query) => query.lt("expiresAt", now))
        .take(batchSize),
      ctx.db
        .query("feedbackReports")
        .withIndex("by_status_and_delivered_at", (query) =>
          query.eq("status", "delivered").lt("deliveredAt", now - 7 * day),
        )
        .take(batchSize),
      ctx.db
        .query("feedbackReports")
        .withIndex("by_status_and_created_at", (query) =>
          query.eq("status", "pending").lt("createdAt", now - 30 * day),
        )
        .take(batchSize),
      ctx.db
        .query("feedbackAttachments")
        .withIndex("by_status_and_created_at", (query) =>
          query.eq("status", "stored").lt("createdAt", now - 7 * day),
        )
        .take(batchSize),
      ctx.db
        .query("feedbackDiagnosticChunks")
        .withIndex("by_created_at", (query) => query.lt("createdAt", now - 7 * day))
        .take(batchSize),
      ctx.db
        .query("rateLimits")
        .withIndex("by_window_started_at", (query) =>
          query.lt("windowStartedAt", now - longestBudgetWindowMs),
        )
        .take(batchSize),
      ctx.db
        .query("testflightSubmissions")
        .withIndex("by_status_and_received_at", (query) =>
          query.eq("status", "cleaned").lt("receivedAt", now - 30 * day),
        )
        .take(batchSize),
      ctx.db
        .query("testflightSubmissions")
        .withIndex("by_status_and_received_at", (query) =>
          query.eq("status", "rejected").lt("receivedAt", now - 30 * day),
        )
        .take(batchSize),
    ]);

    for (const attachment of staleAttachments) {
      await deleteBlob(ctx, attachment);
      await ctx.db.patch(attachment._id, { status: "missing", storageId: undefined });
    }
    const staleDiagReports = new Set(staleDiagChunks.map((chunk) => chunk.reportId));
    for (const reportId of staleDiagReports) {
      await deleteDiagnosticReports(ctx, reportId);
      const report = await ctx.db.get(reportId);
      if (report?.hasDiagnosticReports)
        await ctx.db.patch(reportId, { hasDiagnosticReports: undefined });
    }

    const documents = [
      ...challenges,
      ...deliveredReports,
      ...pendingReports,
      ...rateLimits,
      ...cleanedTestFlight,
      ...rejectedTestFlight,
    ];
    for (const report of [...deliveredReports, ...pendingReports]) {
      await deleteAttachments(ctx, report._id);
      if (report.hasDiagnosticReports) await deleteDiagnosticReports(ctx, report._id);
      if (report.crashLogStorageId) await deleteCrashLog(ctx, report);
    }
    for (const document of documents) await ctx.db.delete(document._id);

    if (
      [
        challenges,
        deliveredReports,
        pendingReports,
        staleAttachments,
        staleDiagChunks,
        rateLimits,
        cleanedTestFlight,
        rejectedTestFlight,
      ].some((rows) => rows.length === batchSize)
    ) {
      await ctx.scheduler.runAfter(0, internal.cleanup.prune, {});
    }
    return { deleted: documents.length };
  },
});
