import { type ObjectType, v } from "convex/values";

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
import { consumeBudget } from "./lib/budget";
import {
  attachmentTypeValidator,
  payloadValidator,
  testflightSubmissionTypeValidator,
} from "./lib/feedback";
import {
  addStoredBytes,
  attachmentsDisabled,
  openMediaBudget,
  refundMediaBudget,
} from "./lib/storage";
import { retryDelayMs } from "./lib/testflight";

const day = 24 * 60 * 60 * 1_000;
const actionLeaseMs = 5 * 60 * 1_000;
const sweepBatchSize = 50;

const activeStatuses = [
  "queued",
  "fetching",
  "fetch_failed",
  "cleanup_pending",
  "cleanup_running",
  "cleanup_verifying",
  "cleanup_failed",
] as const;

const statusLimit = 100;
type Submission = Doc<"testflightSubmissions">;

// Keep counts local to each app. Queue health needs counts as well as the oldest
// timestamp, and the database cannot count an index range without loading its rows.
async function updateCounts(
  ctx: MutationCtx,
  appSlug: string,
  from?: Submission["status"],
  to?: Submission["status"],
) {
  if (from === to) return;
  const row = await ctx.db
    .query("testflightQueueCounts")
    .withIndex("by_app", (q) => q.eq("appSlug", appSlug))
    .unique();
  const counts = { ...row?.counts };
  if (from) {
    if (!counts[from]) throw new Error("Missing TestFlight queue count");
    counts[from]--;
  }
  if (to) counts[to] = (counts[to] ?? 0) + 1;
  if (!row) await ctx.db.insert("testflightQueueCounts", { appSlug, counts });
  else if (Object.values(counts).every((n) => n === 0)) await ctx.db.delete(row._id);
  else await ctx.db.patch(row._id, { counts });
}

export async function patchSubmission(
  ctx: MutationCtx,
  row: Submission,
  patch: Partial<Submission> & Pick<Submission, "status">,
  assets: "discard" | "transfer" = "discard",
) {
  // Only a new report takes ownership. Every other transition ends the attempt's reservation.
  if (row.assetReservations && assets === "discard") await discardAssets(ctx, row);
  const active = activeStatuses.some((status) => status === patch.status);
  const pendingSince = active
    ? isFetchStatus(patch.status)
      ? row.receivedAt
      : (patch.verifiedAt ?? row.verifiedAt ?? row.receivedAt)
    : undefined;
  await updateCounts(
    ctx,
    row.appSlug,
    row.pendingSince === undefined ? undefined : row.status,
    active ? patch.status : undefined,
  );
  await ctx.db.patch(row._id, { ...patch, pendingSince, assetReservations: undefined });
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
  returns: v.union(
    v.object({
      status: v.union(v.literal("accepted"), v.literal("duplicate")),
      testflightId: v.id("testflightSubmissions"),
    }),
    v.object({ status: v.literal("rate_limited"), retryAfterMs: v.number() }),
  ),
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
    // "all" is also a valid app slug. Keep its window distinct from the shared one.
    const appKey = args.appSlug === "all" ? "app:all" : args.appSlug;
    const budget = await consumeBudget(ctx, args.now, [
      { key: `testflight:${appKey}:global`, windowMs: day, limit: 200 },
      { key: "testflight:all:global", windowMs: day, limit: 500 },
    ]);
    if (!budget.ok) return { status: "rate_limited" as const, retryAfterMs: budget.retryAfterMs };
    const testflightId = await ctx.db.insert("testflightSubmissions", {
      appSlug: args.appSlug,
      submissionType: args.submissionType,
      submissionId: args.submissionId,
      requestId: args.requestId,
      status: "queued",
      lastEventId: args.eventId,
      receivedAt: args.now,
      pendingSince: args.now,
      attempts: 0,
      cleanupAttempts: 0,
      nextAttemptAt: args.now,
    });
    await updateCounts(ctx, args.appSlug, undefined, "queued");
    await ctx.scheduler.runAfter(0, internal.testflightActions.fetchSubmission, { testflightId });
    return { status: "accepted" as const, testflightId };
  },
});

const fetchAttempt = { testflightId: v.id("testflightSubmissions"), expectedAttempts: v.number() };
const cleanupAttempt = {
  testflightId: v.id("testflightSubmissions"),
  expectedCleanupAttempts: v.number(),
};

async function ownedSubmission(
  ctx: MutationCtx,
  claim: ObjectType<typeof fetchAttempt> | ObjectType<typeof cleanupAttempt>,
) {
  const row = await ctx.db.get(claim.testflightId);
  if ("expectedAttempts" in claim) {
    return row?.status === "fetching" && row.attempts === claim.expectedAttempts ? row : null;
  }
  return row?.status === "cleanup_running" && row.cleanupAttempts === claim.expectedCleanupAttempts
    ? row
    : null;
}

async function discardAssets(ctx: MutationCtx, row: Submission) {
  const assets = row.assetReservations;
  if (!assets) return;
  for (const asset of assets) {
    // A failed staging response may already have triggered action-side cleanup.
    if (asset.storageId && (await ctx.db.system.get(asset.storageId)))
      await ctx.storage.delete(asset.storageId);
  }
  await refundMediaBudget(ctx, row.appSlug, assets);
  await addStoredBytes(ctx, -assets.reduce((total, asset) => total + asset.bytes, 0));
}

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
      (row.status === "fetch_failed" && (row.nextAttemptAt ?? 0) <= now) ||
      (row.status === "fetching" && (row.leaseUntil ?? 0) <= now);
    if (!eligible) return { proceed: false as const };
    if (isTestFlightGloballyDisabled() || !resolveTestFlightConfig(resolveApp(row.appSlug))) {
      if (row.assetReservations)
        await patchSubmission(ctx, row, {
          status: "queued",
          leaseUntil: undefined,
          nextAttemptAt: now,
        });
      return { proceed: false as const };
    }
    const attempts = row.attempts + 1;
    await patchSubmission(ctx, row, {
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

export const reserveAsset = internalMutation({
  args: { ...fetchAttempt, bytes: v.number() },
  returns: v.union(
    v.literal("reserved"),
    v.literal("stale"),
    v.literal("attachments_disabled"),
    v.literal("attachment_quota"),
  ),
  handler: async (ctx, args) => {
    const { testflightId, bytes } = args;
    const row = await ownedSubmission(ctx, args);
    if (!row) return "stale" as const;
    if (attachmentsDisabled()) return "attachments_disabled" as const;
    const reservedAt = Date.now();
    const media = await openMediaBudget(ctx, reservedAt, row.appSlug);
    if (!media.charge(bytes).ok) return "attachment_quota" as const;
    await media.commit();
    await addStoredBytes(ctx, bytes);
    await ctx.db.patch(testflightId, {
      assetReservations: [...(row.assetReservations ?? []), { bytes, reservedAt }],
    });
    return "reserved" as const;
  },
});

// Persist each blob ID before starting another download so lease recovery can delete it.
export const stageAsset = internalMutation({
  args: { ...fetchAttempt, storageId: v.id("_storage") },
  returns: v.boolean(),
  handler: async (ctx, args) => {
    const { testflightId, storageId } = args;
    const row = await ownedSubmission(ctx, args);
    if (!row) {
      await ctx.storage.delete(storageId);
      return false;
    }
    const assets = row.assetReservations;
    const pending = assets?.at(-1);
    if (!assets || !pending || pending.storageId) throw new Error("Missing asset reservation");
    pending.storageId = storageId;
    await ctx.db.patch(testflightId, { assetReservations: assets });
    return true;
  },
});

export async function scheduleFetchRetry(
  ctx: MutationCtx,
  submission: Submission,
  errorCode: string,
  now: number,
  extraPatch: Pick<Submission, "reportId"> = {},
) {
  const nextAttemptAt = now + retryDelayMs(submission.attempts);
  await patchSubmission(ctx, submission, {
    ...extraPatch,
    status: "fetch_failed",
    lastError: errorCode,
    leaseUntil: undefined,
    nextAttemptAt,
  });
  await ctx.scheduler.runAt(nextAttemptAt, internal.testflightActions.fetchSubmission, {
    testflightId: submission._id,
  });
}

export const recordFetchFailure = internalMutation({
  args: {
    ...fetchAttempt,
    errorCode: v.string(),
    now: v.number(),
  },
  returns: v.null(),
  handler: async (ctx, args) => {
    const { errorCode, now } = args;
    const row = await ownedSubmission(ctx, args);
    if (!row) return null;
    await scheduleFetchRetry(ctx, row, errorCode, now);
    return null;
  },
});

export const rejectSubmission = internalMutation({
  args: {
    ...fetchAttempt,
    reason: v.string(),
  },
  returns: v.null(),
  handler: async (ctx, args) => {
    const { reason } = args;
    const row = await ownedSubmission(ctx, args);
    if (!row) return null;
    await patchSubmission(ctx, row, {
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
    ...fetchAttempt,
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
  returns: v.null(),
  handler: async (ctx, args) => {
    const row = await ownedSubmission(ctx, args);
    // Reclaim already discarded the previous attempt's staged assets.
    if (!row) return null;
    const assets = [...args.attachments, ...(args.crashLog ? [args.crashLog] : [])];
    const reserved = row.assetReservations ?? [];
    if (
      assets.length !== reserved.length ||
      assets.some(
        (asset, i) =>
          asset.storageId !== reserved[i]!.storageId || asset.bytes !== reserved[i]!.bytes,
      )
    )
      throw new Error("TestFlight asset reservation mismatch");
    const existing = await ctx.db
      .query("feedbackReports")
      .withIndex("by_app_and_request_id", (q) =>
        q.eq("appSlug", row.appSlug).eq("requestId", row.requestId),
      )
      .unique();
    if (existing) {
      await patchSubmission(ctx, row, {
        status: "ready",
        reportId: existing._id,
        verifiedAppStoreConnectAppId: args.verifiedAppStoreConnectAppId,
        leaseUntil: undefined,
        nextAttemptAt: undefined,
        lastError: undefined,
      });
      return null;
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

    for (const attachment of args.attachments) {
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

    await patchSubmission(
      ctx,
      row,
      {
        status: "ready",
        reportId,
        verifiedAppStoreConnectAppId: args.verifiedAppStoreConnectAppId,
        leaseUntil: undefined,
        nextAttemptAt: undefined,
        lastError: undefined,
      },
      "transfer",
    );
    return null;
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
    await patchSubmission(ctx, row, {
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
    ...cleanupAttempt,
    nextStatus: v.union(v.literal("cleanup_failed"), v.literal("cleanup_verifying")),
    errorCode: v.string(),
    now: v.number(),
  },
  returns: v.null(),
  handler: async (ctx, args) => {
    const row = await ownedSubmission(ctx, args);
    if (!row) return null;
    const { nextStatus, errorCode, now } = args;
    const delay = retryDelayMs(row.cleanupAttempts);
    const nextAttemptAt = now + delay;
    await patchSubmission(ctx, row, {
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
  args: { ...cleanupAttempt, now: v.number() },
  returns: v.null(),
  handler: async (ctx, args) => {
    const row = await ownedSubmission(ctx, args);
    if (!row) return null;
    const { now } = args;
    await patchSubmission(ctx, row, {
      status: "cleaned",
      cleanedAt: now,
      leaseUntil: undefined,
      nextAttemptAt: undefined,
      lastError: undefined,
    });
    return null;
  },
});

async function sweepStage(
  ctx: MutationCtx,
  status: (typeof activeStatuses)[number],
  now: number,
  cursor: string | null,
) {
  const submissions = ctx.db.query("testflightSubmissions");
  const due =
    status === "fetching" || status === "cleanup_running"
      ? submissions.withIndex("by_status_and_lease_until", (q) =>
          q.eq("status", status).lte("leaseUntil", now),
        )
      : submissions.withIndex("by_status_and_next_attempt", (q) =>
          q.eq("status", status).lte("nextAttemptAt", now),
        );
  const { page, continueCursor, isDone } = await due.paginate({
    cursor,
    numItems: sweepBatchSize,
  });
  const fetch = isFetchStatus(status);
  const action = fetch
    ? internal.testflightActions.fetchSubmission
    : internal.testflightActions.cleanupSubmission;
  for (const row of page) await ctx.scheduler.runAfter(0, action, { testflightId: row._id });
  return { fetch, count: page.length, continueCursor, isDone };
}

export const sweepPending = internalMutation({
  args: { cutoff: v.optional(v.number()), cursors: v.optional(v.record(v.string(), v.string())) },
  returns: v.object({ scheduledFetches: v.number(), scheduledCleanups: v.number() }),
  handler: async (ctx, { cutoff: now = Date.now(), cursors }) => {
    let scheduledFetches = 0;
    let scheduledCleanups = 0;
    // Keep the range fixed and advance only full pages. Actions may not have started yet.
    let full = false;
    const next: Record<string, string> = {};
    for (const status of activeStatuses) {
      if (cursors && cursors[status] === undefined) continue;
      const { fetch, count, continueCursor, isDone } = await sweepStage(
        ctx,
        status,
        now,
        cursors?.[status] ?? null,
      );
      if (fetch) scheduledFetches += count;
      else scheduledCleanups += count;
      if (!isDone) next[status] = continueCursor;
      if (count === sweepBatchSize) full = true;
    }
    if (full || Object.keys(next).length)
      await ctx.scheduler.runAfter(0, internal.testflight.sweepPending, {
        cutoff: now,
        cursors: next,
      });
    return { scheduledFetches, scheduledCleanups };
  },
});

function isFetchStatus(status: Submission["status"]) {
  return status === "queued" || status === "fetching" || status === "fetch_failed";
}

export async function testFlightQueueSummary(ctx: QueryCtx, appSlug?: string) {
  const counters =
    appSlug === undefined
      ? await ctx.db.query("testflightQueueCounts").collect()
      : await ctx.db
          .query("testflightQueueCounts")
          .withIndex("by_app", (q) => q.eq("appSlug", appSlug))
          .collect();
  const groups = await Promise.all(
    activeStatuses.map(async (status) => {
      const tracked = counters.reduce((sum, row) => sum + (row.counts[status] ?? 0), 0);
      const range = (legacy: boolean) =>
        appSlug === undefined
          ? ctx.db.query("testflightSubmissions").withIndex("by_status_and_pending_since", (q) => {
              const byStatus = q.eq("status", status);
              return legacy
                ? byStatus.eq("pendingSince", undefined)
                : byStatus.gt("pendingSince", undefined);
            })
          : ctx.db
              .query("testflightSubmissions")
              .withIndex("by_app_status_and_pending_since", (q) => {
                const byStatus = q.eq("appSlug", appSlug).eq("status", status);
                return legacy
                  ? byStatus.eq("pendingSince", undefined)
                  : byStatus.gt("pendingSince", undefined);
              });
      // Rows from before the index rollout join the counts on their next transition.
      const rows = await range(true).take(statusLimit);
      const oldest = tracked ? await range(false).first() : null;
      return { status, tracked, rows, oldest: oldest?.pendingSince };
    }),
  );
  return summarize(groups);
}

function summarize(
  groups: { status: Submission["status"]; rows: Submission[]; tracked?: number; oldest?: number }[],
) {
  let pendingFetch = 0;
  let failedFetch = 0;
  let pendingCleanup = 0;
  let failedCleanup = 0;
  const times: number[] = [];
  for (const { status, rows, tracked = 0, oldest } of groups) {
    const count = Math.min(statusLimit, tracked + rows.length);
    if (oldest !== undefined) times.push(oldest);
    if (isFetchStatus(status)) {
      pendingFetch += count;
      if (status === "fetch_failed") failedFetch += count;
      for (const row of rows) times.push(row.receivedAt);
    } else {
      pendingCleanup += count;
      if (status === "cleanup_failed") failedCleanup += count;
      // New verifying jobs always come from recordCleanupFailure with an error.
      if (status === "cleanup_verifying")
        failedCleanup += Math.min(
          statusLimit,
          tracked + rows.filter((row) => row.lastError !== undefined).length,
        );
      for (const row of rows) times.push(row.verifiedAt ?? row.receivedAt);
    }
  }
  return {
    pendingFetch,
    failedFetch,
    pendingCleanup,
    failedCleanup,
    oldestPendingAt: times.length ? Math.min(...times) : null,
  };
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
    const groups = await Promise.all(
      activeStatuses.map(async (status) => ({
        status,
        rows: await (appSlug !== undefined
          ? ctx.db
              .query("testflightSubmissions")
              .withIndex("by_app_and_status", (q) => q.eq("appSlug", appSlug).eq("status", status))
              .take(statusLimit)
          : ctx.db
              .query("testflightSubmissions")
              .withIndex("by_status_and_received_at", (q) => q.eq("status", status))
              .take(statusLimit)),
      })),
    );
    const rows = groups.flatMap((group) => group.rows);
    const { pendingFetch, failedFetch, pendingCleanup, failedCleanup } = summarize(groups);
    return {
      pendingFetch,
      failedFetch,
      pendingCleanup,
      failedCleanup,
      items: rows
        .sort((a, b) => a.receivedAt - b.receivedAt)
        .slice(0, statusLimit)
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
