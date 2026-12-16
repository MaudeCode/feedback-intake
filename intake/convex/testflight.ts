import { v } from "convex/values";

import { internal } from "./_generated/api";
import type { Doc } from "./_generated/dataModel";
import {
  internalMutation,
  internalQuery,
  type MutationCtx,
  type QueryCtx,
} from "./_generated/server";
import releaseInfo from "./releaseInfo.json";
import { isTestFlightGloballyDisabled, resolveApp, resolveTestFlightConfig } from "./lib/apps";
import {
  attachmentTypeValidator,
  payloadValidator,
  testflightSubmissionTypeValidator,
} from "./lib/feedback";
import { retryDelayMs } from "./lib/testflight";

const actionLeaseMs = 5 * 60 * 1_000;
const sweepBatchSize = 50;

async function addStoredBytes(ctx: MutationCtx, delta: number) {
  if (delta === 0) return;
  const usage = await ctx.db.query("feedbackAttachmentUsage").first();
  if (usage) await ctx.db.patch(usage._id, { storedBytes: Math.max(0, usage.storedBytes + delta) });
  else await ctx.db.insert("feedbackAttachmentUsage", { storedBytes: Math.max(0, delta) });
}

export const receiveWebhook = internalMutation({
  args: {
    appSlug: v.string(),
    submissionType: testflightSubmissionTypeValidator,
    submissionId: v.string(),
    requestId: v.string(),
    eventId: v.string(),
    now: v.number(),
  },
  returns: v.object({
    status: v.union(v.literal("accepted"), v.literal("duplicate")),
    testflightId: v.id("testflightSubmissions"),
  }),
  handler: async (ctx, args) => {
    const existing = await ctx.db
      .query("testflightSubmissions")
      .withIndex("by_app_type_submission", (q) =>
        q
          .eq("appSlug", args.appSlug)
          .eq("submissionType", args.submissionType)
          .eq("submissionId", args.submissionId),
      )
      .unique();
    if (existing) {
      return { status: "duplicate" as const, testflightId: existing._id };
    }
    const testflightId = await ctx.db.insert("testflightSubmissions", {
      appSlug: args.appSlug,
      submissionType: args.submissionType,
      submissionId: args.submissionId,
      requestId: args.requestId,
      status: "queued",
      lastEventId: args.eventId,
      receivedAt: args.now,
      attempts: 0,
      cleanupAttempts: 0,
      nextAttemptAt: args.now,
    });
    await ctx.scheduler.runAfter(0, internal.testflightActions.fetchSubmission, { testflightId });
    return { status: "accepted" as const, testflightId };
  },
});

export const beginFetch = internalMutation({
  args: { testflightId: v.id("testflightSubmissions"), now: v.number() },
  returns: v.union(
    v.object({
      proceed: v.literal(true),
      appSlug: v.string(),
      submissionType: testflightSubmissionTypeValidator,
      submissionId: v.string(),
      requestId: v.string(),
      attempts: v.number(),
    }),
    v.object({ proceed: v.literal(false) }),
  ),
  handler: async (ctx, { testflightId, now }) => {
    const row = await ctx.db.get(testflightId);
    if (!row) return { proceed: false as const };
    const eligible =
      row.status === "queued" ||
      row.status === "fetch_failed" ||
      (row.status === "fetching" && (row.leaseUntil ?? 0) <= now);
    if (!eligible) return { proceed: false as const };
    if (isTestFlightGloballyDisabled()) return { proceed: false as const };
    if (!resolveTestFlightConfig(resolveApp(row.appSlug))) return { proceed: false as const };
    const attempts = row.attempts + 1;
    await ctx.db.patch(row._id, {
      status: "fetching",
      attempts,
      leaseUntil: now + actionLeaseMs,
      nextAttemptAt: undefined,
    });
    return {
      proceed: true as const,
      appSlug: row.appSlug,
      submissionType: row.submissionType,
      submissionId: row.submissionId,
      requestId: row.requestId,
      attempts,
    };
  },
});

export const recordFetchFailure = internalMutation({
  args: {
    testflightId: v.id("testflightSubmissions"),
    errorCode: v.string(),
    now: v.number(),
  },
  returns: v.null(),
  handler: async (ctx, { testflightId, errorCode, now }) => {
    const row = await ctx.db.get(testflightId);
    if (!row || row.status !== "fetching") return null;
    const delay = retryDelayMs(row.attempts);
    const nextAttemptAt = now + delay;
    await ctx.db.patch(row._id, {
      status: "fetch_failed",
      lastError: errorCode,
      leaseUntil: undefined,
      nextAttemptAt,
    });
    await ctx.scheduler.runAt(nextAttemptAt, internal.testflightActions.fetchSubmission, {
      testflightId: row._id,
    });
    return null;
  },
});

export const rejectSubmission = internalMutation({
  args: {
    testflightId: v.id("testflightSubmissions"),
    reason: v.string(),
  },
  returns: v.null(),
  handler: async (ctx, { testflightId, reason }) => {
    const row = await ctx.db.get(testflightId);
    if (!row || (row.status !== "fetching" && row.status !== "queued")) return null;
    await ctx.db.patch(row._id, {
      status: "rejected",
      rejectionReason: reason,
      leaseUntil: undefined,
      nextAttemptAt: undefined,
      lastError: undefined,
    });
    return null;
  },
});

export const enqueueReport = internalMutation({
  args: {
    testflightId: v.id("testflightSubmissions"),
    verifiedAppStoreConnectAppId: v.string(),
    payloadHash: v.string(),
    payload: payloadValidator,
    attachments: v.array(
      v.object({
        index: v.number(),
        contentType: attachmentTypeValidator,
        bytes: v.number(),
        sha256: v.string(),
        storageId: v.id("_storage"),
      }),
    ),
    crashLog: v.optional(
      v.object({
        storageId: v.id("_storage"),
        bytes: v.number(),
        sha256: v.string(),
      }),
    ),
    now: v.number(),
  },
  returns: v.object({
    status: v.union(v.literal("enqueued"), v.literal("duplicate"), v.literal("skipped")),
    orphanStorageIds: v.array(v.id("_storage")),
  }),
  handler: async (ctx, args) => {
    const uploadedStorageIds = [
      ...args.attachments.map((item) => item.storageId),
      ...(args.crashLog ? [args.crashLog.storageId] : []),
    ];
    const row = await ctx.db.get(args.testflightId);
    if (!row || row.status !== "fetching") {
      return { status: "skipped" as const, orphanStorageIds: uploadedStorageIds };
    }
    const existing = await ctx.db
      .query("feedbackReports")
      .withIndex("by_app_and_request_id", (q) =>
        q.eq("appSlug", row.appSlug).eq("requestId", row.requestId),
      )
      .unique();
    if (existing) {
      await ctx.db.patch(row._id, {
        status: "ready",
        reportId: existing._id,
        verifiedAppStoreConnectAppId: args.verifiedAppStoreConnectAppId,
        leaseUntil: undefined,
        nextAttemptAt: undefined,
        lastError: undefined,
      });
      return { status: "duplicate" as const, orphanStorageIds: uploadedStorageIds };
    }

    const reportId = await ctx.db.insert("feedbackReports", {
      appSlug: row.appSlug,
      requestId: row.requestId,
      payloadHash: args.payloadHash,
      tier: "unverified",
      payload: {
        ...args.payload,
        server: { webVersion: releaseInfo.version },
      },
      ...(args.crashLog
        ? {
            crashLogStorageId: args.crashLog.storageId,
            crashLogBytes: args.crashLog.bytes,
            crashLogSha256: args.crashLog.sha256,
          }
        : {}),
      testflightSubmissionId: row._id,
      status: "pending",
      createdAt: args.now,
      queuedAt: args.now,
    });

    let addedBytes = args.crashLog?.bytes ?? 0;
    for (const attachment of args.attachments) {
      addedBytes += attachment.bytes;
      await ctx.db.insert("feedbackAttachments", {
        appSlug: row.appSlug,
        reportId,
        index: attachment.index,
        contentType: attachment.contentType,
        bytes: attachment.bytes,
        sha256: attachment.sha256,
        status: "stored",
        storageId: attachment.storageId,
        createdAt: args.now,
      });
    }
    await addStoredBytes(ctx, addedBytes);

    await ctx.db.patch(row._id, {
      status: "ready",
      reportId,
      verifiedAppStoreConnectAppId: args.verifiedAppStoreConnectAppId,
      leaseUntil: undefined,
      nextAttemptAt: undefined,
      lastError: undefined,
    });
    return { status: "enqueued" as const, orphanStorageIds: [] };
  },
});

export const beginCleanup = internalMutation({
  args: { testflightId: v.id("testflightSubmissions"), now: v.number() },
  returns: v.union(
    v.object({
      proceed: v.literal(true),
      appSlug: v.string(),
      submissionType: testflightSubmissionTypeValidator,
      submissionId: v.string(),
      previousStatus: v.union(
        v.literal("cleanup_pending"),
        v.literal("cleanup_verifying"),
        v.literal("cleanup_failed"),
        v.literal("cleanup_running"),
      ),
      cleanupAttempts: v.number(),
    }),
    v.object({ proceed: v.literal(false) }),
  ),
  handler: async (ctx, { testflightId, now }) => {
    const row = await ctx.db.get(testflightId);
    if (!row) return { proceed: false as const };
    // Never delete without durable verification proof from a verified Kanvil read-back.
    if (
      row.verifiedAt === undefined ||
      !row.ticketKey ||
      !row.ticketId ||
      !row.verifiedAppStoreConnectAppId
    ) {
      return { proceed: false as const };
    }
    const appConfig = resolveApp(row.appSlug)?.testflight;
    if (!appConfig || appConfig.appStoreConnectAppId !== row.verifiedAppStoreConnectAppId) {
      return { proceed: false as const };
    }
    const previousStatus =
      row.status === "cleanup_pending" ||
      row.status === "cleanup_verifying" ||
      row.status === "cleanup_failed"
        ? row.status
        : row.status === "cleanup_running" && (row.leaseUntil ?? 0) <= now
          ? row.status
          : null;
    if (!previousStatus) return { proceed: false as const };
    const cleanupAttempts = row.cleanupAttempts + 1;
    await ctx.db.patch(row._id, {
      status: "cleanup_running",
      cleanupAttempts,
      leaseUntil: now + actionLeaseMs,
      nextAttemptAt: undefined,
    });
    return {
      proceed: true as const,
      appSlug: row.appSlug,
      submissionType: row.submissionType,
      submissionId: row.submissionId,
      previousStatus,
      cleanupAttempts,
    };
  },
});

export const recordCleanupFailure = internalMutation({
  args: {
    testflightId: v.id("testflightSubmissions"),
    nextStatus: v.union(v.literal("cleanup_failed"), v.literal("cleanup_verifying")),
    errorCode: v.string(),
    now: v.number(),
  },
  returns: v.null(),
  handler: async (ctx, { testflightId, nextStatus, errorCode, now }) => {
    const row = await ctx.db.get(testflightId);
    if (!row || row.status !== "cleanup_running") return null;
    const delay = retryDelayMs(row.cleanupAttempts);
    const nextAttemptAt = now + delay;
    await ctx.db.patch(row._id, {
      status: nextStatus,
      lastError: errorCode,
      leaseUntil: undefined,
      nextAttemptAt,
    });
    await ctx.scheduler.runAt(nextAttemptAt, internal.testflightActions.cleanupSubmission, {
      testflightId: row._id,
    });
    return null;
  },
});

export const completeCleanup = internalMutation({
  args: { testflightId: v.id("testflightSubmissions"), now: v.number() },
  returns: v.null(),
  handler: async (ctx, { testflightId, now }) => {
    const row = await ctx.db.get(testflightId);
    if (!row || row.status !== "cleanup_running") return null;
    await ctx.db.patch(row._id, {
      status: "cleaned",
      cleanedAt: now,
      leaseUntil: undefined,
      nextAttemptAt: undefined,
      lastError: undefined,
    });
    return null;
  },
});

export const sweepPending = internalMutation({
  args: {},
  returns: v.object({ scheduledFetches: v.number(), scheduledCleanups: v.number() }),
  handler: async (ctx) => {
    const now = Date.now();
    let scheduledFetches = 0;
    let scheduledCleanups = 0;

    const fetchStatuses = ["queued", "fetch_failed", "fetching"] as const;
    for (const status of fetchStatuses) {
      const rows = await ctx.db
        .query("testflightSubmissions")
        .withIndex("by_status_and_next_attempt", (q) => q.eq("status", status))
        .take(sweepBatchSize);
      for (const row of rows) {
        const due =
          status === "fetching" ? (row.leaseUntil ?? 0) <= now : (row.nextAttemptAt ?? 0) <= now;
        if (!due) continue;
        await ctx.scheduler.runAfter(0, internal.testflightActions.fetchSubmission, {
          testflightId: row._id,
        });
        scheduledFetches += 1;
      }
    }

    const cleanupStatuses = [
      "cleanup_pending",
      "cleanup_verifying",
      "cleanup_failed",
      "cleanup_running",
    ] as const;
    for (const status of cleanupStatuses) {
      const rows = await ctx.db
        .query("testflightSubmissions")
        .withIndex("by_status_and_next_attempt", (q) => q.eq("status", status))
        .take(sweepBatchSize);
      for (const row of rows) {
        const due =
          status === "cleanup_running"
            ? (row.leaseUntil ?? 0) <= now
            : (row.nextAttemptAt ?? 0) <= now;
        if (!due) continue;
        await ctx.scheduler.runAfter(0, internal.testflightActions.cleanupSubmission, {
          testflightId: row._id,
        });
        scheduledCleanups += 1;
      }
    }

    return { scheduledFetches, scheduledCleanups };
  },
});

export async function collectActiveTestFlightSubmissions(
  ctx: { db: QueryCtx["db"] },
  appSlug?: string,
) {
  const activeStatuses = [
    "queued",
    "fetching",
    "fetch_failed",
    "cleanup_pending",
    "cleanup_running",
    "cleanup_verifying",
    "cleanup_failed",
  ] as const;
  const groups = await Promise.all(
    activeStatuses.map((statusName) =>
      appSlug !== undefined
        ? ctx.db
            .query("testflightSubmissions")
            .withIndex("by_app_and_status", (q) =>
              q.eq("appSlug", appSlug).eq("status", statusName),
            )
            .take(100)
        : ctx.db
            .query("testflightSubmissions")
            .withIndex("by_status_and_received_at", (q) => q.eq("status", statusName))
            .take(100),
    ),
  );
  const rows: Doc<"testflightSubmissions">[] = groups.flat();
  let pendingFetch = 0;
  let failedFetch = 0;
  let pendingCleanup = 0;
  let failedCleanup = 0;
  let oldestPendingAt: number | null = null;
  for (const row of rows) {
    const isFetch =
      row.status === "queued" || row.status === "fetching" || row.status === "fetch_failed";
    const ts = isFetch ? row.receivedAt : (row.verifiedAt ?? row.receivedAt);
    oldestPendingAt = oldestPendingAt === null ? ts : Math.min(oldestPendingAt, ts);
    if (isFetch) {
      pendingFetch += 1;
      if (row.status === "fetch_failed") failedFetch += 1;
    } else {
      pendingCleanup += 1;
      if (
        row.status === "cleanup_failed" ||
        (row.status === "cleanup_verifying" && row.lastError !== undefined)
      ) {
        failedCleanup += 1;
      }
    }
  }
  return { rows, pendingFetch, failedFetch, pendingCleanup, failedCleanup, oldestPendingAt };
}

export const status = internalQuery({
  args: { appSlug: v.optional(v.string()) },
  returns: v.object({
    pendingFetch: v.number(),
    failedFetch: v.number(),
    pendingCleanup: v.number(),
    failedCleanup: v.number(),
    items: v.array(
      v.object({
        appId: v.string(),
        submissionType: testflightSubmissionTypeValidator,
        submissionId: v.string(),
        status: v.string(),
        attempts: v.number(),
        cleanupAttempts: v.number(),
        ticketKey: v.optional(v.string()),
        lastError: v.optional(v.string()),
        receivedAt: v.number(),
        verifiedAt: v.optional(v.number()),
        nextAttemptAt: v.optional(v.number()),
      }),
    ),
  }),
  handler: async (ctx, { appSlug }) => {
    const { rows, pendingFetch, failedFetch, pendingCleanup, failedCleanup } =
      await collectActiveTestFlightSubmissions(ctx, appSlug);
    return {
      pendingFetch,
      failedFetch,
      pendingCleanup,
      failedCleanup,
      items: rows
        .sort((a, b) => a.receivedAt - b.receivedAt)
        .slice(0, 100)
        .map((row) => ({
          appId: row.appSlug,
          submissionType: row.submissionType,
          submissionId: row.submissionId,
          status: row.status,
          attempts: row.attempts,
          cleanupAttempts: row.cleanupAttempts,
          ...(row.ticketKey ? { ticketKey: row.ticketKey } : {}),
          ...(row.lastError ? { lastError: row.lastError } : {}),
          receivedAt: row.receivedAt,
          ...(row.verifiedAt !== undefined ? { verifiedAt: row.verifiedAt } : {}),
          ...(row.nextAttemptAt !== undefined ? { nextAttemptAt: row.nextAttemptAt } : {}),
        })),
    };
  },
});
