import { v } from "convex/values";

import { internal } from "./_generated/api";
import type { Id } from "./_generated/dataModel";
import { internalMutation, type MutationCtx } from "./_generated/server";
import {
  deleteAttachments,
  deleteBlob,
  deleteCrashLog,
  deleteDiagnosticReports,
  followFor,
} from "./feedback";
import { configuredApps } from "./lib/apps";
import { longestBudgetWindowMs } from "./lib/budget";
import { bucketKey } from "./lib/feed";
import { retryDelayMs } from "./lib/testflight";

const batchSize = 100;
const day = 24 * 60 * 60 * 1_000;

async function resetTestFlightSubmissionForRefetch(
  ctx: MutationCtx,
  submissionId: Id<"testflightSubmissions">,
  errorCode: string,
  now: number,
) {
  const submission = await ctx.db.get(submissionId);
  if (!submission || submission.status !== "ready") return;
  const nextAttemptAt = now + retryDelayMs(submission.attempts);
  await ctx.db.patch(submission._id, {
    status: "fetch_failed",
    reportId: undefined,
    lastError: errorCode,
    leaseUntil: undefined,
    nextAttemptAt,
  });
  await ctx.scheduler.runAt(nextAttemptAt, internal.testflightActions.fetchSubmission, {
    testflightId: submission._id,
  });
}

export const prune = internalMutation({
  args: {},
  returns: v.object({ deleted: v.number() }),
  handler: async (ctx) => {
    const now = Date.now();
    const [
      expiredFollows,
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
        .query("feedbackFollows")
        .withIndex("by_expires_at", (q) => q.lte("expiresAt", now))
        .take(batchSize),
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

    // ponytail: backfills follows stored before bucket keys; delete once none remain.
    const unbucketed = [];
    for (const appSlug of configuredApps().keys())
      unbucketed.push(
        ...(await ctx.db
          .query("feedbackFollows")
          .withIndex("by_app_bucket", (q) => q.eq("appSlug", appSlug).eq("bucket", undefined))
          .take(batchSize)),
      );
    for (const follow of unbucketed)
      await ctx.db.patch(follow._id, { bucket: await bucketKey(follow.publicKey) });

    const requeuedReportIds = new Set<Id<"feedbackReports">>();
    let deletedCount = 0;

    for (const attachment of staleAttachments) {
      if (requeuedReportIds.has(attachment.reportId)) continue;
      const report = await ctx.db.get(attachment.reportId);
      if (report?.status === "pending" && report.testflightSubmissionId) {
        requeuedReportIds.add(report._id);
        await deleteAttachments(ctx, report._id);
        if (report.crashLogStorageId) await deleteCrashLog(ctx, report);
        await ctx.db.delete(report._id);
        deletedCount += 1;
        await resetTestFlightSubmissionForRefetch(
          ctx,
          report.testflightSubmissionId,
          "queued_evidence_expired",
          now,
        );
        continue;
      }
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

    const activePendingReports = pendingReports.filter(
      (report) => !requeuedReportIds.has(report._id),
    );
    const documents = [
      ...expiredFollows,
      ...challenges,
      ...deliveredReports,
      ...activePendingReports,
      ...rateLimits,
      ...cleanedTestFlight,
      ...rejectedTestFlight,
    ];
    for (const report of [...deliveredReports, ...activePendingReports]) {
      await deleteAttachments(ctx, report._id);
      if (report.hasDiagnosticReports) await deleteDiagnosticReports(ctx, report._id);
      if (report.crashLogStorageId) await deleteCrashLog(ctx, report);
      if (report.status === "pending" && !report.testflightSubmissionId) {
        const follow = await followFor(ctx, report.appSlug, report.requestId);
        if (follow && follow.expiresAt > now) await ctx.db.delete(follow._id);
      }
      if (report.status === "pending" && report.testflightSubmissionId) {
        await resetTestFlightSubmissionForRefetch(
          ctx,
          report.testflightSubmissionId,
          "queued_report_expired",
          now,
        );
      }
    }
    for (const document of documents) await ctx.db.delete(document._id);
    deletedCount += documents.length;

    if (
      [
        expiredFollows,
        challenges,
        deliveredReports,
        pendingReports,
        staleAttachments,
        staleDiagChunks,
        rateLimits,
        cleanedTestFlight,
        rejectedTestFlight,
      ].some((rows) => rows.length === batchSize) ||
      unbucketed.length >= batchSize
    ) {
      await ctx.scheduler.runAfter(0, internal.cleanup.prune, {});
    }
    return { deleted: deletedCount };
  },
});

const retiredFeedFields = {
  feedbackFeeds: ["v1Generation", "pages", "pending", "wake"],
  feedbackFollows: ["publication"],
};

/**
 * One-off for FBK-22: run once with `{}`, then delete it with the fields it clears.
 * Pages through `feedbackFeeds`, then `feedbackFollows`; running it again changes nothing.
 */
export const clearRetiredFeedFields = internalMutation({
  args: {
    table: v.optional(v.union(v.literal("feedbackFeeds"), v.literal("feedbackFollows"))),
    cursor: v.optional(v.string()),
  },
  returns: v.null(),
  handler: async (ctx, { table = "feedbackFeeds", cursor = null }) => {
    const { page, isDone, continueCursor } = await ctx.db
      .query(table)
      .paginate({ cursor, numItems: batchSize });
    for (const row of page) {
      const stale = retiredFeedFields[table].filter((field) => field in row);
      if (stale.length)
        await ctx.db.patch(row._id, Object.fromEntries(stale.map((field) => [field, undefined])));
    }
    const next = !isDone
      ? { table, cursor: continueCursor }
      : table === "feedbackFeeds" && { table: "feedbackFollows" as const };
    if (next) await ctx.scheduler.runAfter(0, internal.cleanup.clearRetiredFeedFields, next);
    return null;
  },
});
