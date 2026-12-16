import { v } from "convex/values";

import { internal } from "./_generated/api";
import type { Id } from "./_generated/dataModel";
import { internalAction } from "./_generated/server";
import releaseInfo from "./releaseInfo.json";
import { isTestFlightGloballyDisabled, resolveApp, resolveTestFlightConfig } from "./lib/apps";
import {
  confirmTestFlightSubmissionAbsent,
  deleteTestFlightSubmission,
  downloadTestFlightScreenshot,
  fetchTestFlightCrashLog,
  fetchTestFlightSubmission,
  readAppleApiCredentials,
} from "./lib/appleApi";
import { sha256, sha256Hex } from "./lib/crypto";
import { buildTestFlightTitle, redactCrashLog, sanitizeComment } from "./lib/testflight";

export const fetchSubmission = internalAction({
  args: { testflightId: v.id("testflightSubmissions") },
  returns: v.null(),
  handler: async (ctx, { testflightId }) => {
    const now = Date.now();
    const claimed = await ctx.runMutation(internal.testflight.beginFetch, { testflightId, now });
    if (!claimed.proceed) return null;

    const app = resolveApp(claimed.appSlug);
    const appConfig = resolveTestFlightConfig(app);
    if (isTestFlightGloballyDisabled() || !appConfig) {
      await ctx.runMutation(internal.testflight.recordFetchFailure, {
        testflightId,
        errorCode: "testflight_disabled",
        now: Date.now(),
      });
      return null;
    }

    const credentials = readAppleApiCredentials();
    if (!credentials) {
      await ctx.runMutation(internal.testflight.recordFetchFailure, {
        testflightId,
        errorCode: "missing_apple_credentials",
        now: Date.now(),
      });
      return null;
    }

    const fetched = await fetchTestFlightSubmission(
      credentials,
      claimed.submissionType,
      claimed.submissionId,
      now,
    );
    if (fetched.status === "not_found") {
      if (claimed.attempts < 3) {
        await ctx.runMutation(internal.testflight.recordFetchFailure, {
          testflightId,
          errorCode: "apple_http_404",
          now: Date.now(),
        });
      } else {
        await ctx.runMutation(internal.testflight.rejectSubmission, {
          testflightId,
          reason: "submission_not_found",
        });
      }
      return null;
    }
    if (fetched.status === "error") {
      await ctx.runMutation(internal.testflight.recordFetchFailure, {
        testflightId,
        errorCode: fetched.code,
        now: Date.now(),
      });
      return null;
    }

    // Independently confirm app ownership from Apple's build -> app relationship and bundle IDs.
    const { ownership } = fetched.submission;
    const appIdMatches = ownership.appStoreConnectAppId === appConfig.appStoreConnectAppId;
    const bundleCandidates = [ownership.appBundleId, ownership.submissionBuildBundleId].filter(
      (value): value is string => value !== null,
    );
    const bundleMatches =
      bundleCandidates.length > 0 &&
      bundleCandidates.every((bundle) => bundle === appConfig.bundleId);
    if (!appIdMatches || !bundleMatches) {
      await ctx.runMutation(internal.testflight.rejectSubmission, {
        testflightId,
        reason: "app_mismatch",
      });
      return null;
    }

    const uploadedStorageIds: Id<"_storage">[] = [];
    const cleanupUploaded = async () => {
      await Promise.all(
        uploadedStorageIds.map((storageId) => ctx.storage.delete(storageId).catch(() => undefined)),
      );
    };

    try {
      const attachments: Array<{
        index: number;
        contentType: "image/png" | "image/jpeg" | "image/heic";
        bytes: number;
        sha256: string;
        storageId: Id<"_storage">;
      }> = [];
      let crashLog: { storageId: Id<"_storage">; bytes: number; sha256: string } | undefined;
      let crashLogStatus: "attached" | "absent" | undefined;

      if (claimed.submissionType === "screenshot") {
        if (fetched.submission.screenshotUrls.length === 0) {
          await ctx.runMutation(internal.testflight.recordFetchFailure, {
            testflightId,
            errorCode: "missing_screenshot_assets",
            now: Date.now(),
          });
          return null;
        }
        for (const [index, url] of fetched.submission.screenshotUrls.entries()) {
          const downloaded = await downloadTestFlightScreenshot(url);
          if (downloaded.status !== "ok") {
            await cleanupUploaded();
            await ctx.runMutation(internal.testflight.recordFetchFailure, {
              testflightId,
              errorCode: downloaded.code,
              now: Date.now(),
            });
            return null;
          }
          const storageId = await ctx.storage.store(
            new Blob([downloaded.data], { type: "application/octet-stream" }),
          );
          uploadedStorageIds.push(storageId);
          attachments.push({
            index,
            contentType: downloaded.contentType,
            bytes: downloaded.bytes,
            sha256: downloaded.sha256,
            storageId,
          });
        }
      } else {
        const logResult = await fetchTestFlightCrashLog(credentials, claimed.submissionId, now);
        if (logResult.status === "error") {
          await cleanupUploaded();
          await ctx.runMutation(internal.testflight.recordFetchFailure, {
            testflightId,
            errorCode: logResult.code,
            now: Date.now(),
          });
          return null;
        }
        if (logResult.status === "found") {
          const redacted = redactCrashLog(
            logResult.logText,
            fetched.submission.testerEmail ? [fetched.submission.testerEmail] : [],
          );
          const bytes = new TextEncoder().encode(redacted);
          const storageId = await ctx.storage.store(
            new Blob([bytes], { type: "text/plain; charset=utf-8" }),
          );
          uploadedStorageIds.push(storageId);
          crashLog = {
            storageId,
            bytes: bytes.byteLength,
            sha256: await sha256Hex(bytes),
          };
          crashLogStatus = "attached";
        } else {
          crashLogStatus = "absent";
        }
      }

      const body = sanitizeComment(fetched.submission.comment, fetched.submission.testerEmail);
      const title = buildTestFlightTitle(
        claimed.submissionType,
        body,
        fetched.submission.appVersion,
        fetched.submission.buildVersion,
      );
      const payload = {
        requestId: claimed.requestId,
        kind: "bug" as const,
        title,
        body,
        client: {
          platform: "ios" as const,
          ...(fetched.submission.appVersion ? { appVersion: fetched.submission.appVersion } : {}),
          ...(fetched.submission.osVersion ? { osVersion: fetched.submission.osVersion } : {}),
          ...(fetched.submission.deviceModel
            ? { deviceModel: fetched.submission.deviceModel }
            : {}),
        },
        ...(attachments.length
          ? {
              attachments: attachments.map(({ contentType, bytes, sha256: digest }) => ({
                contentType,
                bytes,
                sha256: digest,
              })),
            }
          : {}),
        server: { webVersion: releaseInfo.version },
        testflight: {
          submissionType: claimed.submissionType,
          submissionId: claimed.submissionId,
          ...(fetched.submission.buildVersion
            ? { buildVersion: fetched.submission.buildVersion }
            : {}),
          ...(fetched.submission.createdDate
            ? { submittedAt: fetched.submission.createdDate }
            : {}),
          ...(crashLogStatus ? { crashLogStatus } : {}),
        },
      };

      const enqueued = await ctx.runMutation(internal.testflight.enqueueReport, {
        testflightId,
        verifiedAppStoreConnectAppId: appConfig.appStoreConnectAppId,
        payloadHash: await sha256(JSON.stringify(payload)),
        payload,
        attachments,
        ...(crashLog ? { crashLog } : {}),
        now: Date.now(),
      });
      if (enqueued.orphanStorageIds.length > 0) {
        await Promise.all(
          enqueued.orphanStorageIds.map((storageId) =>
            ctx.storage.delete(storageId).catch(() => undefined),
          ),
        );
      }
    } catch {
      await cleanupUploaded();
      await ctx.runMutation(internal.testflight.recordFetchFailure, {
        testflightId,
        errorCode: "unexpected_fetch_error",
        now: Date.now(),
      });
    }
    return null;
  },
});

export const cleanupSubmission = internalAction({
  args: { testflightId: v.id("testflightSubmissions") },
  returns: v.null(),
  handler: async (ctx, { testflightId }) => {
    const now = Date.now();
    const claimed = await ctx.runMutation(internal.testflight.beginCleanup, { testflightId, now });
    if (!claimed.proceed) return null;

    const credentials = readAppleApiCredentials();
    if (!credentials) {
      await ctx.runMutation(internal.testflight.recordCleanupFailure, {
        testflightId,
        nextStatus: "cleanup_failed",
        errorCode: "missing_apple_credentials",
        now: Date.now(),
      });
      return null;
    }

    try {
      // If a previous attempt already sent DELETE or was interrupted mid-run,
      // reconcile first with a fresh Apple read.
      if (
        claimed.previousStatus === "cleanup_verifying" ||
        claimed.previousStatus === "cleanup_running"
      ) {
        const check = await confirmTestFlightSubmissionAbsent(
          credentials,
          claimed.submissionType,
          claimed.submissionId,
          now,
        );
        if (check.status === "absent") {
          await ctx.runMutation(internal.testflight.completeCleanup, {
            testflightId,
            now: Date.now(),
          });
          return null;
        }
        if (check.status === "error") {
          await ctx.runMutation(internal.testflight.recordCleanupFailure, {
            testflightId,
            nextStatus: "cleanup_verifying",
            errorCode: check.code,
            now: Date.now(),
          });
          return null;
        }
        // Still present on Apple: fall through to DELETE + confirm below.
      }

      const deleted = await deleteTestFlightSubmission(
        credentials,
        claimed.submissionType,
        claimed.submissionId,
        now,
      );
      if (deleted.status === "error") {
        // Reconcile ambiguous DELETE result immediately with a fresh Apple read.
        const reconcile = await confirmTestFlightSubmissionAbsent(
          credentials,
          claimed.submissionType,
          claimed.submissionId,
          Date.now(),
        );
        if (reconcile.status === "absent") {
          await ctx.runMutation(internal.testflight.completeCleanup, {
            testflightId,
            now: Date.now(),
          });
          return null;
        }
        await ctx.runMutation(internal.testflight.recordCleanupFailure, {
          testflightId,
          nextStatus: "cleanup_failed",
          errorCode: deleted.code,
          now: Date.now(),
        });
        return null;
      }

      // Confirm absence with a fresh Apple GET before marking cleaned.
      const confirmed = await confirmTestFlightSubmissionAbsent(
        credentials,
        claimed.submissionType,
        claimed.submissionId,
        Date.now(),
      );
      if (confirmed.status === "absent") {
        await ctx.runMutation(internal.testflight.completeCleanup, {
          testflightId,
          now: Date.now(),
        });
        return null;
      }
      if (confirmed.status === "present") {
        await ctx.runMutation(internal.testflight.recordCleanupFailure, {
          testflightId,
          nextStatus: "cleanup_failed",
          errorCode: "still_present_after_delete",
          now: Date.now(),
        });
        return null;
      }
      await ctx.runMutation(internal.testflight.recordCleanupFailure, {
        testflightId,
        nextStatus: "cleanup_verifying",
        errorCode: confirmed.code,
        now: Date.now(),
      });
    } catch {
      await ctx.runMutation(internal.testflight.recordCleanupFailure, {
        testflightId,
        nextStatus: "cleanup_failed",
        errorCode: "unexpected_cleanup_error",
        now: Date.now(),
      });
    }
    return null;
  },
});
