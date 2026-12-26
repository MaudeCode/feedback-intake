import { createHash, createHmac, generateKeyPairSync, randomUUID } from "node:crypto";
import { convexTest } from "convex-test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { api, internal } from "../convex/_generated/api";
import schema from "../convex/schema";

const modules = import.meta.glob("../convex/**/*.ts");
const operatorToken = "synthetic-operator-token";
const operatorHash = createHash("sha256").update(operatorToken).digest("hex");
const xenonWebhookSecret = "synthetic-xenon-webhook-secret";
const leonidaWebhookSecret = "synthetic-leonida-webhook-secret";
const xenonAscAppId = "6740000001";
const leonidaAscAppId = "6740000002";
const xenonBundleId = "dev.example.xenon";
const leonidaBundleId = "dev.example.leonida";
const ascIssuerId = "11111111-2222-3333-4444-555555555555";
const ascKeyId = "KEY1234567";
const now = 1_800_000_000_000;

const { privateKey: ascPrivateKey } = generateKeyPairSync("ec", {
  namedCurve: "prime256v1",
});
const ascPrivateKeyPem = ascPrivateKey.export({ format: "pem", type: "pkcs8" }).toString();

const pngBytes = Buffer.concat([
  Buffer.from("89504e470d0a1a0a", "hex"),
  Buffer.from("synthetic-testflight-screenshot-payload"),
]);

function appsConfig(options?: { xenonEnabled?: boolean; leonidaEnabled?: boolean }) {
  return JSON.stringify([
    {
      appId: "xenon",
      appleAppIds: [`TEAM123456.${xenonBundleId}`],
      anonymousVerifiedReports: true,
      testflight: {
        enabled: options?.xenonEnabled ?? true,
        appStoreConnectAppId: xenonAscAppId,
        bundleId: xenonBundleId,
        webhookSecretEnv: "TESTFLIGHT_WEBHOOK_SECRET_XENON",
      },
    },
    {
      appId: "leonida",
      appleAppIds: [`TEAM123456.${leonidaBundleId}`],
      testflight: {
        enabled: options?.leonidaEnabled ?? true,
        appStoreConnectAppId: leonidaAscAppId,
        bundleId: leonidaBundleId,
        webhookSecretEnv: "TESTFLIGHT_WEBHOOK_SECRET_LEONIDA",
      },
    },
  ]);
}

function signAppleWebhook(rawBody: string, secret: string): string {
  const digest = createHmac("sha256", secret).update(rawBody).digest("hex");
  return `hmacsha256=${digest}`;
}

function webhookEvent(
  eventType:
    | "betaFeedbackScreenshotSubmissionCreated"
    | "betaFeedbackCrashSubmissionCreated"
    | "webhookPingCreated"
    | "appStoreVersionAppVersionStateUpdated",
  submissionId?: string,
  eventId: string = randomUUID(),
) {
  if (eventType === "webhookPingCreated") {
    return JSON.stringify({
      data: {
        type: eventType,
        id: eventId,
        version: 1,
        attributes: { timestamp: "2026-12-16T12:00:00Z" },
      },
    });
  }
  if (eventType === "appStoreVersionAppVersionStateUpdated") {
    return JSON.stringify({
      data: {
        type: eventType,
        id: eventId,
        attributes: { timestamp: "2026-12-16T12:00:00Z" },
      },
    });
  }
  const instanceType =
    eventType === "betaFeedbackScreenshotSubmissionCreated"
      ? "betaFeedbackScreenshotSubmissions"
      : "betaFeedbackCrashSubmissions";
  return JSON.stringify({
    data: {
      type: eventType,
      id: eventId,
      attributes: { timestamp: "2026-12-16T12:00:00Z" },
      relationships: {
        instance: {
          data: {
            type: instanceType,
            id: submissionId ?? "sub-default",
          },
        },
      },
    },
    version: "1",
  });
}

type FakeAppleSubmission = {
  type: "screenshot" | "crash";
  id: string;
  appStoreConnectAppId: string;
  bundleId: string;
  buildId: string;
  appVersion: string;
  buildVersion: string;
  comment: string;
  email: string;
  deviceModel: string;
  osVersion: string;
  createdDate: string;
  screenshotUrl?: string;
  screenshotCount?: number;
  screenshotBytes?: Uint8Array;
  screenshotStatus?: number;
  crashLogText?: string | null;
  crashLogStatus?: number;
  deleted?: boolean;
};

function createFakeAppleApi(submissions: FakeAppleSubmission[]) {
  const byKey = new Map<string, FakeAppleSubmission>(
    submissions.map((item) => [`${item.type}:${item.id}`, item]),
  );
  const calls: Array<{ method: string; url: string }> = [];
  const deleteFailures = new Map<string, Array<"error" | "still_present" | "confirm_error">>();
  const screenshotFailures = new Map<string, number>();

  const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const method = (init?.method ?? "GET").toUpperCase();
    calls.push({ method, url });

    // Signed screenshot CDN download
    for (const item of byKey.values()) {
      if (item.screenshotUrl && url === item.screenshotUrl) {
        const remainingFails = screenshotFailures.get(item.id) ?? 0;
        if (remainingFails > 0) {
          screenshotFailures.set(item.id, remainingFails - 1);
          return new Response("upstream error", { status: 503 });
        }
        if (item.screenshotStatus && item.screenshotStatus !== 200) {
          return new Response("failed", { status: item.screenshotStatus });
        }
        return new Response(new Uint8Array(item.screenshotBytes ?? pngBytes), {
          status: 200,
          headers: { "content-type": "application/octet-stream" },
        });
      }
    }

    // All App Store Connect API calls must carry a Bearer ES256 JWT.
    const headers = new Headers(init?.headers);
    const auth = headers.get("authorization") ?? "";
    if (!auth.startsWith("Bearer ") || auth.split(".").length !== 3) {
      return new Response(JSON.stringify({ errors: [{ status: "401" }] }), { status: 401 });
    }

    const parsed = new URL(url);
    const screenshotMatch = /^\/v1\/betaFeedbackScreenshotSubmissions\/([^/]+)$/.exec(
      parsed.pathname,
    );
    const crashMatch = /^\/v1\/betaFeedbackCrashSubmissions\/([^/]+)$/.exec(parsed.pathname);
    const crashLogMatch = /^\/v1\/betaFeedbackCrashSubmissions\/([^/]+)\/crashLog$/.exec(
      parsed.pathname,
    );
    const buildMatch = /^\/v1\/builds\/([^/]+)$/.exec(parsed.pathname);

    if (buildMatch && method === "GET") {
      const buildId = decodeURIComponent(buildMatch[1]!);
      const owner = [...byKey.values()].find((item) => item.buildId === buildId);
      if (!owner) return new Response("not found", { status: 404 });
      return new Response(
        JSON.stringify({
          data: {
            type: "builds",
            id: owner.buildId,
            attributes: { version: owner.buildVersion },
            relationships: {
              app: { data: { type: "apps", id: owner.appStoreConnectAppId } },
              preReleaseVersion: {
                data: { type: "preReleaseVersions", id: `prv-${owner.buildId}` },
              },
            },
          },
          included: [
            {
              type: "apps",
              id: owner.appStoreConnectAppId,
              attributes: { bundleId: owner.bundleId },
            },
            {
              type: "preReleaseVersions",
              id: `prv-${owner.buildId}`,
              attributes: { version: owner.appVersion },
            },
          ],
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }

    if (crashLogMatch && method === "GET") {
      const id = decodeURIComponent(crashLogMatch[1]!);
      const item = byKey.get(`crash:${id}`);
      if (!item || item.deleted) return new Response("not found", { status: 404 });
      if (item.crashLogStatus && item.crashLogStatus !== 200) {
        return new Response("error", { status: item.crashLogStatus });
      }
      if (item.crashLogText === null || item.crashLogText === undefined) {
        return new Response("not found", { status: 404 });
      }
      return new Response(
        JSON.stringify({
          data: {
            type: "betaCrashLogs",
            id: `log-${id}`,
            attributes: { logText: item.crashLogText },
          },
        }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }

    const subMatch = screenshotMatch
      ? { type: "screenshot" as const, id: decodeURIComponent(screenshotMatch[1]!) }
      : crashMatch
        ? { type: "crash" as const, id: decodeURIComponent(crashMatch[1]!) }
        : null;

    if (subMatch) {
      const item = byKey.get(`${subMatch.type}:${subMatch.id}`);
      if (method === "DELETE") {
        const queuedFailure = deleteFailures.get(subMatch.id)?.shift();
        if (queuedFailure === "error") {
          return new Response("transient apple error", { status: 503 });
        }
        if (queuedFailure === "still_present") {
          // Simulates 204 accepted by Apple, but resource remains visible on read-back.
          return new Response(null, { status: 204 });
        }
        if (queuedFailure === "confirm_error") {
          if (item) item.deleted = true;
          deleteFailures.set(`${subMatch.id}:get`, ["confirm_error"]);
          return new Response(null, { status: 204 });
        }
        if (!item || item.deleted) return new Response("not found", { status: 404 });
        item.deleted = true;
        return new Response(null, { status: 204 });
      }
      if (method === "GET") {
        const getFail = deleteFailures.get(`${subMatch.id}:get`)?.shift();
        if (getFail === "confirm_error") {
          return new Response("confirm read error", { status: 503 });
        }
        if (!item || item.deleted) return new Response("not found", { status: 404 });
        return new Response(
          JSON.stringify({
            data: {
              type:
                subMatch.type === "screenshot"
                  ? "betaFeedbackScreenshotSubmissions"
                  : "betaFeedbackCrashSubmissions",
              id: item.id,
              attributes: {
                createdDate: item.createdDate,
                comment: item.comment,
                email: item.email,
                deviceModel: item.deviceModel,
                osVersion: item.osVersion,
                buildBundleId: item.bundleId,
                ...(subMatch.type === "screenshot"
                  ? {
                      screenshots: item.screenshotUrl
                        ? Array.from({ length: item.screenshotCount ?? 1 }, () => ({
                            url: item.screenshotUrl,
                            width: 1179,
                            height: 2556,
                            expirationDate: "2026-12-17T00:00:00Z",
                          }))
                        : [],
                    }
                  : {}),
              },
              relationships: {
                build: { data: { type: "builds", id: item.buildId } },
                tester: { data: { type: "betaTesters", id: "tester-secret-id-99" } },
              },
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
    }

    return new Response("not found", { status: 404 });
  });

  return { fetchMock, calls, byKey, deleteFailures, screenshotFailures };
}

beforeEach(() => {
  vi.useFakeTimers({ now });
  vi.stubEnv("FEEDBACK_OPERATOR_TOKEN_SHA256", operatorHash);
  vi.stubEnv("INTAKE_APPS_JSON", appsConfig());
  vi.stubEnv("TESTFLIGHT_WEBHOOK_SECRET_XENON", xenonWebhookSecret);
  vi.stubEnv("TESTFLIGHT_WEBHOOK_SECRET_LEONIDA", leonidaWebhookSecret);
  vi.stubEnv("APP_STORE_CONNECT_ISSUER_ID", ascIssuerId);
  vi.stubEnv("APP_STORE_CONNECT_KEY_ID", ascKeyId);
  vi.stubEnv("APP_STORE_CONNECT_PRIVATE_KEY", ascPrivateKeyPem);
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

describe("TestFlight webhook routing, verification, and cleanup", () => {
  it("routes signed screenshot and crash webhooks per app, ignores signed pings, and rejects invalid or cross-app deliveries", async () => {
    const screenshotSignedUrl =
      "https://apple-cdn.example/signed/xenon-shot.png?token=secret-signed-asset-token";
    const apple = createFakeAppleApi([
      {
        type: "screenshot",
        id: "shot-xenon-1",
        appStoreConnectAppId: xenonAscAppId,
        bundleId: xenonBundleId,
        buildId: "build-xenon-1",
        appVersion: "2.4.0",
        buildVersion: "108",
        comment: "Tab bar clips on split screen",
        email: "tester-xenon@example.test",
        deviceModel: "iPhone17,1",
        osVersion: "18.4",
        createdDate: "2026-12-16T11:55:00Z",
        screenshotUrl: screenshotSignedUrl,
      },
      {
        type: "crash",
        id: "crash-leonida-1",
        appStoreConnectAppId: leonidaAscAppId,
        bundleId: leonidaBundleId,
        buildId: "build-leonida-1",
        appVersion: "1.1.0",
        buildVersion: "22",
        comment: "Crashed opening map",
        email: "tester-leonida@example.test",
        deviceModel: "iPhone16,2",
        osVersion: "18.3",
        createdDate: "2026-12-16T11:58:00Z",
        crashLogText: [
          '{"incident_id":"11111111-AAAA-BBBB-CCCC-222222222222","deviceIdentifierForVendor":"33333333-DDDD-EEEE-FFFF-444444444444","crashReporterKey":"5555555566666666777777778888888899999999","betaIdentifier":"AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE","anonymousUUID":"99999999-8888-7777-6666-555555555555","udid":"deadbeef123456"}',
          "Incident Identifier: 11111111-AAAA-BBBB-CCCC-222222222222",
          "Beta Identifier:     FEDCBA98-7654-3210-FEDC-BA9876543210",
          "CrashReporter Key:   0123456789abcdef0123456789abcdef01234567",
          "Anonymous UUID:      12345678-90AB-CDEF-1234-567890ABCDEF",
          "Exception Type: EXC_BAD_ACCESS",
          "Contact: tester-leonida@example.test",
          "Path: /Users/privateuser/Library/Application Support/app",
          "Auth: Bearer eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturevalue",
          "Asset: https://apple-cdn.example/asset?signature=topsecret123",
        ].join("\n"),
      },
    ]);
    vi.stubGlobal("fetch", apple.fetchMock);

    const backend = convexTest(schema, modules);

    // Signed test ping succeeds with zero intake side effects.
    const pingBody = webhookEvent("webhookPingCreated");
    const pingRes = await backend.fetch("/v1/apps/xenon/testflight", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-apple-signature": signAppleWebhook(pingBody, xenonWebhookSecret),
      },
      body: pingBody,
    });
    expect(pingRes.status).toBe(200);
    expect(
      await backend.query(api.feedback.pendingSignal, { token: operatorToken, appId: "xenon" }),
    ).toEqual([]);

    // Invalid signature, malformed JSON, unsupported event, and disabled app are refused.
    const validShotBody = webhookEvent("betaFeedbackScreenshotSubmissionCreated", "shot-xenon-1");
    expect(
      (
        await backend.fetch("/v1/apps/xenon/testflight", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-apple-signature": signAppleWebhook(validShotBody, leonidaWebhookSecret),
          },
          body: validShotBody,
        })
      ).status,
    ).toBe(401);

    const malformed = "{not-json";
    expect(
      (
        await backend.fetch("/v1/apps/xenon/testflight", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-apple-signature": signAppleWebhook(malformed, xenonWebhookSecret),
          },
          body: malformed,
        })
      ).status,
    ).toBe(400);

    const unsupported = webhookEvent("appStoreVersionAppVersionStateUpdated");
    expect(
      (
        await backend.fetch("/v1/apps/xenon/testflight", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-apple-signature": signAppleWebhook(unsupported, xenonWebhookSecret),
          },
          body: unsupported,
        })
      ).status,
    ).toBe(400);

    // Cross-app event: signed for Xenon webhook, but points to Leonida's submission ID.
    const crossAppBody = webhookEvent("betaFeedbackCrashSubmissionCreated", "crash-leonida-1");
    const crossAppRes = await backend.fetch("/v1/apps/xenon/testflight", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-apple-signature": signAppleWebhook(crossAppBody, xenonWebhookSecret),
      },
      body: crossAppBody,
    });
    expect(crossAppRes.status).toBe(202);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    expect(
      await backend.query(api.feedback.pendingSignal, { token: operatorToken, appId: "xenon" }),
    ).toEqual([]);
    expect(apple.byKey.get("crash:crash-leonida-1")?.deleted).not.toBe(true);

    // Authorized deliveries for both apps (plus duplicate with different event ID).
    const xenonRes = await backend.fetch("/v1/apps/xenon/testflight", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-apple-signature": signAppleWebhook(validShotBody, xenonWebhookSecret),
      },
      body: validShotBody,
    });
    expect(xenonRes.status).toBe(202);

    const dupShotBody = webhookEvent(
      "betaFeedbackScreenshotSubmissionCreated",
      "shot-xenon-1",
      randomUUID(),
    );
    const dupRes = await backend.fetch("/v1/apps/xenon/testflight", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-apple-signature": signAppleWebhook(dupShotBody, xenonWebhookSecret),
      },
      body: dupShotBody,
    });
    expect(dupRes.status).toBe(202);

    const leonidaBody = webhookEvent("betaFeedbackCrashSubmissionCreated", "crash-leonida-1");
    const leonidaRes = await backend.fetch("/v1/apps/leonida/testflight", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-apple-signature": signAppleWebhook(leonidaBody, leonidaWebhookSecret),
      },
      body: leonidaBody,
    });
    expect(leonidaRes.status).toBe(202);

    await backend.finishAllScheduledFunctions(vi.runAllTimers);

    // Verify Xenon queue has exactly 1 report, redacted & stripped of PII/URLs/installId.
    const xenonPendingRes = await backend.fetch("/v1/feedback/pending?limit=50&appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(xenonPendingRes.status).toBe(200);
    const xenonText = await xenonPendingRes.text();
    expect(xenonText).not.toContain("tester-xenon@example.test");
    expect(xenonText).not.toContain("tester-secret-id-99");
    expect(xenonText).not.toContain("secret-signed-asset-token");
    expect(xenonText).not.toContain(ascPrivateKeyPem);
    const xenonPending = JSON.parse(xenonText) as {
      reports: Array<{
        reportId: string;
        tier: string;
        payload: {
          installId?: string;
          client: { appVersion?: string; osVersion?: string; deviceModel?: string };
          testflight?: {
            submissionType: string;
            submissionId: string;
            buildVersion?: string;
          };
        };
        attachments: Array<{
          index: number;
          status: string;
          contentType: string;
          bytes: number;
          sha256: string;
        }>;
      }>;
    };
    expect(xenonPending.reports).toHaveLength(1);
    const xenonReport = xenonPending.reports[0]!;
    expect(xenonReport.tier).toBe("unverified");
    expect(xenonReport.payload.installId).toBeUndefined();
    expect(xenonReport.payload.client).toMatchObject({
      appVersion: "2.4.0",
      osVersion: "18.4",
      deviceModel: "iPhone17,1",
    });
    expect(xenonReport.payload.testflight).toMatchObject({
      submissionType: "screenshot",
      submissionId: "shot-xenon-1",
      buildVersion: "108",
    });
    expect(xenonReport.attachments).toHaveLength(1);
    expect(xenonReport.attachments[0]?.status).toBe("stored");

    // Verify Leonida crash report has redacted crash log without PII/UDID/secrets.
    const leonidaPendingRes = await backend.fetch("/v1/feedback/pending?limit=50&appId=leonida", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(leonidaPendingRes.status).toBe(200);
    const leonidaPending = (await leonidaPendingRes.json()) as {
      reports: Array<{
        reportId: string;
        hasCrashLog?: boolean;
        crashLogBytes?: number;
        crashLogSha256?: string;
        payload: {
          testflight?: { submissionType: string; submissionId: string; crashLogStatus?: string };
        };
      }>;
    };
    expect(leonidaPending.reports).toHaveLength(1);
    const leonidaReport = leonidaPending.reports[0]!;
    expect(leonidaReport.hasCrashLog).toBe(true);
    expect(leonidaReport.payload.testflight?.crashLogStatus).toBe("attached");

    const crashLogRes = await backend.fetch(`/v1/feedback/${leonidaReport.reportId}/crash-log`, {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(crashLogRes.status).toBe(200);
    const crashLogText = await crashLogRes.text();
    expect(crashLogText).toContain("EXC_BAD_ACCESS");
    expect(crashLogText).not.toContain("tester-leonida@example.test");
    expect(crashLogText).not.toContain("11111111-AAAA-BBBB-CCCC-222222222222");
    expect(crashLogText).not.toContain("33333333-DDDD-EEEE-FFFF-444444444444");
    expect(crashLogText).not.toContain("5555555566666666777777778888888899999999");
    expect(crashLogText).not.toContain("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE");
    expect(crashLogText).not.toContain("99999999-8888-7777-6666-555555555555");
    expect(crashLogText).not.toContain("FEDCBA98-7654-3210-FEDC-BA9876543210");
    expect(crashLogText).not.toContain("0123456789abcdef0123456789abcdef01234567");
    expect(crashLogText).not.toContain("12345678-90AB-CDEF-1234-567890ABCDEF");
    expect(crashLogText).not.toContain("deadbeef123456");
    expect(crashLogText).not.toContain("privateuser");
    expect(crashLogText).not.toContain("signaturevalue");
    expect(crashLogText).not.toContain("topsecret123");

    // Ticket key alone cannot authorize /ack or Apple deletion for TestFlight reports.
    const unverifiedAck = await backend.fetch(`/v1/feedback/${xenonReport.reportId}/ack`, {
      method: "POST",
      headers: { authorization: `Bearer ${operatorToken}`, "content-type": "application/json" },
      body: JSON.stringify({ ticketKey: "XENIN-1" }),
    });
    expect(unverifiedAck.status).toBe(400);
    expect(apple.byKey.get("screenshot:shot-xenon-1")?.deleted).not.toBe(true);

    // Verified /ack deletes ONLY shot-xenon-1 on Apple and confirms absence with fresh GET,
    // leaving crash-leonida-1 completely untouched.
    const verifiedAck = await backend.fetch(`/v1/feedback/${xenonReport.reportId}/ack`, {
      method: "POST",
      headers: { authorization: `Bearer ${operatorToken}`, "content-type": "application/json" },
      body: JSON.stringify({
        ticketKey: "XENIN-1",
        verification: {
          ticketId: "ticket-xenon-1",
          kanvilProjectId: "xenon-inbox",
          verifiedAt: now,
          attachments: [
            {
              name: "attachment-0.png",
              contentType: "image/png",
              bytes: 123,
              sha256: createHash("sha256").update("sanitized-png").digest("hex"),
            },
          ],
          crashLogStatus: "not_applicable",
        },
      }),
    });
    expect(verifiedAck.status).toBe(200);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);

    expect(apple.byKey.get("screenshot:shot-xenon-1")?.deleted).toBe(true);
    expect(apple.byKey.get("crash:crash-leonida-1")?.deleted).not.toBe(true);
    const xenonDeleteIndex = apple.calls.findIndex(
      (c) =>
        c.method === "DELETE" && c.url.endsWith("/betaFeedbackScreenshotSubmissions/shot-xenon-1"),
    );
    const xenonConfirmGetIndex = apple.calls.findIndex(
      (c, i) =>
        i > xenonDeleteIndex &&
        c.method === "GET" &&
        c.url.endsWith("/betaFeedbackScreenshotSubmissions/shot-xenon-1"),
    );
    expect(xenonDeleteIndex).toBeGreaterThan(-1);
    expect(xenonConfirmGetIndex).toBeGreaterThan(xenonDeleteIndex);

    // Replay of already-cleaned submission must NEVER recreate the ticket.
    const lateReplay = webhookEvent(
      "betaFeedbackScreenshotSubmissionCreated",
      "shot-xenon-1",
      randomUUID(),
    );
    expect(
      (
        await backend.fetch("/v1/apps/xenon/testflight", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-apple-signature": signAppleWebhook(lateReplay, xenonWebhookSecret),
          },
          body: lateReplay,
        })
      ).status,
    ).toBe(202);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    expect(
      await backend.query(api.feedback.pendingSignal, { token: operatorToken, appId: "xenon" }),
    ).toEqual([]);
  });

  it("records confirmed crash log absence, retries failed retrieval and interrupted cleanup with backoff, and respects disable controls", async () => {
    const apple = createFakeAppleApi([
      {
        type: "crash",
        id: "crash-missing-log",
        appStoreConnectAppId: xenonAscAppId,
        bundleId: xenonBundleId,
        buildId: "build-xenon-2",
        appVersion: "2.4.1",
        buildVersion: "109",
        comment: "App closed on launch",
        email: "tester@example.test",
        deviceModel: "iPhone17,2",
        osVersion: "18.4",
        createdDate: "2026-12-16T12:10:00Z",
        crashLogText: null,
      },
      {
        type: "screenshot",
        id: "shot-retry-1",
        appStoreConnectAppId: xenonAscAppId,
        bundleId: xenonBundleId,
        buildId: "build-xenon-2",
        appVersion: "2.4.1",
        buildVersion: "109",
        comment: "Glitch on settings",
        email: "tester@example.test",
        deviceModel: "iPhone17,2",
        osVersion: "18.4",
        createdDate: "2026-12-16T12:11:00Z",
        screenshotUrl: "https://apple-cdn.example/signed/retry.png?sig=abc",
      },
    ]);
    // Simulate first screenshot download failure, and ambiguous + interrupted Apple cleanup.
    apple.screenshotFailures.set("shot-retry-1", 1);
    apple.deleteFailures.set("crash-missing-log", ["error", "still_present", "confirm_error"]);
    vi.stubGlobal("fetch", apple.fetchMock);

    const backend = convexTest(schema, modules);

    // Disabled globally refuses webhook without side effects.
    vi.stubEnv("TESTFLIGHT_INTAKE_DISABLED", "1");
    const crashBody = webhookEvent("betaFeedbackCrashSubmissionCreated", "crash-missing-log");
    expect(
      (
        await backend.fetch("/v1/apps/xenon/testflight", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-apple-signature": signAppleWebhook(crashBody, xenonWebhookSecret),
          },
          body: crashBody,
        })
      ).status,
    ).toBe(503);
    vi.stubEnv("TESTFLIGHT_INTAKE_DISABLED", "");

    // Per-app disabled refuses webhook without side effects.
    vi.stubEnv("INTAKE_APPS_JSON", appsConfig({ xenonEnabled: false }));
    expect(
      (
        await backend.fetch("/v1/apps/xenon/testflight", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-apple-signature": signAppleWebhook(crashBody, xenonWebhookSecret),
          },
          body: crashBody,
        })
      ).status,
    ).toBe(404);
    vi.stubEnv("INTAKE_APPS_JSON", appsConfig({ xenonEnabled: true }));

    // Enqueue crash with confirmed absent crash log.
    expect(
      (
        await backend.fetch("/v1/apps/xenon/testflight", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-apple-signature": signAppleWebhook(crashBody, xenonWebhookSecret),
          },
          body: crashBody,
        })
      ).status,
    ).toBe(202);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);

    const pendingRes = await backend.fetch("/v1/feedback/pending?limit=50&appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    const pending = (await pendingRes.json()) as {
      reports: Array<{
        reportId: string;
        hasCrashLog?: boolean;
        payload: { testflight?: { crashLogStatus?: string } };
      }>;
    };
    expect(pending.reports).toHaveLength(1);
    const report = pending.reports[0]!;
    expect(report.hasCrashLog).toBeUndefined();
    expect(report.payload.testflight?.crashLogStatus).toBe("absent");

    // Verified ack triggers cleanup; simulated failures exercise error -> still_present -> confirm_error -> reconciled absent!
    const ackRes = await backend.fetch(`/v1/feedback/${report.reportId}/ack`, {
      method: "POST",
      headers: { authorization: `Bearer ${operatorToken}`, "content-type": "application/json" },
      body: JSON.stringify({
        ticketKey: "XENIN-99",
        verification: {
          ticketId: "ticket-99",
          kanvilProjectId: "xenon-inbox",
          verifiedAt: now,
          attachments: [],
          crashLogStatus: "absent",
        },
      }),
    });
    expect(ackRes.status).toBe(200);

    // Run first scheduled cleanup attempt (hits 503 error) without running the 60s backoff timer yet.
    vi.runOnlyPendingTimers();
    await backend.finishInProgressScheduledFunctions();
    const statusMidRes = await backend.fetch("/v1/feedback/queue-status?appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    const statusMid = (await statusMidRes.json()) as {
      failureStage: string | null;
      testflight?: { failedCleanup: number; pendingCleanup: number };
    };
    expect(statusMid.failureStage).toBe("apple_cleanup");
    expect(statusMid.testflight?.pendingCleanup).toBeGreaterThanOrEqual(1);
    expect(statusMid.testflight?.failedCleanup).toBe(1);

    // Operator /v1/testflight/status also exposes pending/failed cleanup details without secrets.
    const tfStatusRes = await backend.fetch("/v1/testflight/status?appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(tfStatusRes.status).toBe(200);
    const tfStatus = (await tfStatusRes.json()) as {
      failedCleanup: number;
      items: Array<{ submissionId: string; status: string; ticketKey?: string }>;
    };
    expect(tfStatus.failedCleanup).toBe(1);
    expect(tfStatus.items).toEqual([
      expect.objectContaining({
        submissionId: "crash-missing-log",
        status: "cleanup_failed",
        ticketKey: "XENIN-99",
      }),
    ]);

    // Advance all scheduled backoff retries until cleanup reconciles and confirms absence!
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    expect(apple.byKey.get("crash:crash-missing-log")?.deleted).toBe(true);

    const statusAfterRes = await backend.fetch("/v1/feedback/queue-status?appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(await statusAfterRes.json()).toEqual({
      oldestPendingCreatedAt: null,
      lastSuccessfulDeliveryAt: now,
      failureStage: null,
    });

    // Failed screenshot retrieval retries with backoff and succeeds when Apple recovers.
    const shotBody = webhookEvent("betaFeedbackScreenshotSubmissionCreated", "shot-retry-1");
    expect(
      (
        await backend.fetch("/v1/apps/xenon/testflight", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-apple-signature": signAppleWebhook(shotBody, xenonWebhookSecret),
          },
          body: shotBody,
        })
      ).status,
    ).toBe(202);
    vi.runOnlyPendingTimers();
    await backend.finishInProgressScheduledFunctions();
    const fetchFailedRes = await backend.fetch("/v1/feedback/queue-status?appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect((await fetchFailedRes.json()) as { failureStage: string | null }).toMatchObject({
      failureStage: "apple_fetch",
    });

    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    expect(
      await backend.query(api.feedback.pendingSignal, { token: operatorToken, appId: "xenon" }),
    ).toHaveLength(1);
  });

  const asset: FakeAppleSubmission = {
    type: "screenshot",
    id: "asset",
    appStoreConnectAppId: xenonAscAppId,
    bundleId: xenonBundleId,
    buildId: "build",
    appVersion: "1",
    buildVersion: "1",
    comment: "Crash",
    email: "tester@example.test",
    deviceModel: "iPhone17,1",
    osVersion: "18.4",
    createdDate: "2026-12-16T12:10:00Z",
    screenshotUrl: "https://apple-cdn.example/asset.png",
    screenshotCount: 2,
    crashLogText: "💥 tester@example.test",
  };

  it.each([
    ["storage", "screenshot", "attachment_quota"],
    ["per app", "screenshot", "attachment_quota"],
    ["across apps", "crash", "attachment_quota"],
    ["disabled", "crash", "attachments_disabled"],
  ] as const)(
    "defers TestFlight assets at the %s limit and retries without leaking bytes",
    async (limit, type, lastError) => {
      const backend = convexTest(schema, modules);
      const apple = createFakeAppleApi([{ ...asset, type }]);
      vi.stubGlobal("fetch", apple.fetchMock);
      vi.stubEnv("FEEDBACK_ATTACHMENTS_DISABLED", limit === "disabled" ? "1" : "0");
      const bytes =
        type === "crash" ? Buffer.byteLength("💥 [REDACTED_EMAIL]") : 2 * pngBytes.length;
      // Leave enough room for the first screenshot, one byte short of the complete submission.
      const storedBytes = limit === "storage" ? 2_000_000_001 - bytes : 0;
      const appKey = "feedback-bytes:xenon:global";
      const globalKey = "feedback-bytes:all:global";
      const appBytes = limit === "per app" ? 200_000_001 - bytes : 0;
      const globalBytes = limit === "across apps" ? 600_000_001 - bytes : 0;
      const usage = await backend.run(async ({ db }) => {
        for (const [key, attempts] of [
          [appKey, appBytes],
          [globalKey, globalBytes],
        ] as const) {
          await db.insert("rateLimits", {
            key,
            attempts,
            windowStartedAt: now - 86_400_000 + 60_000,
          });
        }
        return db.insert("feedbackAttachmentUsage", { storedBytes });
      });
      const { testflightId } = await backend.mutation(internal.testflight.receiveWebhook, {
        appSlug: "xenon",
        submissionType: type,
        submissionId: "asset",
        requestId: "req",
        eventId: "event",
        now,
      });
      const state = () =>
        backend.run(async ({ db }) => ({
          submission: await db.get(testflightId),
          blobs: (await db.system.query("_storage").collect()).length,
          reports: (await db.query("feedbackReports").collect()).length,
          stored: (await db.get(usage))?.storedBytes,
          budgets: Object.fromEntries(
            (await db.query("rateLimits").collect()).map((row) => [row.key, row.attempts]),
          ),
        }));
      vi.runOnlyPendingTimers();
      await backend.finishInProgressScheduledFunctions();
      expect(await state()).toMatchObject({
        submission: { status: "fetch_failed", lastError, nextAttemptAt: now + 60_000 },
        blobs: 0,
        reports: 0,
        stored: storedBytes,
        budgets: { [appKey]: appBytes, [globalKey]: globalBytes },
      });
      expect(apple.calls.some((call) => call.method === "DELETE")).toBe(false);
      vi.stubEnv("FEEDBACK_ATTACHMENTS_DISABLED", "0");
      await backend.run(({ db }) => db.patch(usage, { storedBytes: 0 }));
      await backend.finishAllScheduledFunctions(vi.runAllTimers);
      expect(await state()).toMatchObject({
        submission: { status: "ready", attempts: 2 },
        blobs: type === "crash" ? 1 : 2,
        reports: 1,
        stored: bytes,
        budgets: { [appKey]: bytes, [globalKey]: bytes },
      });
    },
  );

  it("discards a partial TestFlight upload on lease recovery and ignores the old worker's failure", async () => {
    const backend = convexTest(schema, modules);
    const apple = createFakeAppleApi([asset]);
    const { testflightId } = await backend.mutation(internal.testflight.receiveWebhook, {
      appSlug: "xenon",
      submissionType: asset.type,
      submissionId: asset.id,
      requestId: "req",
      eventId: "event",
      now,
    });
    const baseFetch = apple.fetchMock.getMockImplementation()!;
    let downloads = 0;
    apple.fetchMock.mockImplementation(async (input, init) => {
      if (input === asset.screenshotUrl && ++downloads === 2) {
        vi.setSystemTime(now + 300_000);
        await backend.mutation(internal.testflight.beginFetch, { testflightId, now: Date.now() });
        return new Response("unavailable", { status: 503 });
      }
      return baseFetch(input, init);
    });
    vi.stubGlobal("fetch", apple.fetchMock);
    vi.runOnlyPendingTimers();
    await backend.finishInProgressScheduledFunctions();
    expect(await backend.run(({ db }) => db.get(testflightId))).toMatchObject({
      status: "fetching",
      attempts: 2,
    });
    expect(await backend.run(({ db }) => db.system.query("_storage").collect())).toEqual([]);
    vi.setSystemTime(now + 600_000);
    await backend.mutation(internal.testflight.sweepPending, {});
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    expect(await backend.run(({ db }) => db.get(testflightId))).toMatchObject({
      status: "ready",
      attempts: 3,
    });
    const bytes = 2 * pngBytes.length;
    expect(
      await backend.run(({ db }) => db.query("feedbackAttachmentUsage").unique()),
    ).toMatchObject({ storedBytes: bytes });
    expect(await backend.run(({ db }) => db.query("rateLimits").collect())).toMatchObject([
      { attempts: bytes },
      { attempts: bytes },
    ]);
  });

  it("reports TestFlight queue counts and age without reading the entire backlog", async () => {
    const backend = convexTest({ schema, modules, transactionLimits: { documentsRead: 10 } });
    vi.stubEnv("TESTFLIGHT_INTAKE_DISABLED", "1");
    for (let i = 0; i < 20; i++) {
      await backend.mutation(internal.testflight.receiveWebhook, {
        appSlug: i ? "xenon" : "leonida",
        submissionType: "crash",
        submissionId: String(i),
        requestId: String(i),
        eventId: String(i),
        now: now + i,
      });
    }
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    expect(await backend.query(internal.feedback.queueStatus, { appSlug: "xenon" })).toMatchObject({
      oldestPendingCreatedAt: now + 1,
      testflight: { pendingFetch: 19, failedFetch: 0 },
    });
    expect(await backend.query(internal.feedback.queueStatus, {})).toMatchObject({
      oldestPendingCreatedAt: now,
      testflight: { pendingFetch: 20 },
    });
  });

  it("sweeps expired leases beyond active jobs and continues a full due batch exactly once", async () => {
    const backend = convexTest(schema, modules);
    // Leave the jobs unchanged while the continuation runs. No Apple requests are needed.
    vi.stubEnv("TESTFLIGHT_INTAKE_DISABLED", "1");
    const due = await backend.run(async ({ db }) => {
      const ids = [];
      for (const status of ["fetching", "cleanup_running"] as const) {
        for (let i = 0; i < 101; i++) {
          const id = await db.insert("testflightSubmissions", {
            appSlug: "xenon",
            submissionType: "crash",
            submissionId: status + i,
            requestId: status + i,
            lastEventId: "event",
            receivedAt: now - 1000,
            status,
            attempts: 1,
            cleanupAttempts: 0,
            leaseUntil: i < 50 ? now + 1000 : now,
          });
          if (i >= 50) ids.push(id);
        }
      }
      return ids;
    });
    expect(await backend.mutation(internal.testflight.sweepPending, {})).toEqual({
      scheduledFetches: 50,
      scheduledCleanups: 50,
    });
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    const jobs = await backend.run(({ db }) => db.system.query("_scheduled_functions").collect());
    const ids = jobs.flatMap((job) => job.args[0].testflightId ?? []);
    expect(ids.sort()).toEqual(due.sort());
  });

  it("handles concurrent webhooks, ambiguous delete reconciliation, lease-expired sweep recovery, and post-prune replay without duplicating tickets", async () => {
    const apple = createFakeAppleApi([
      {
        type: "screenshot",
        id: "shot-concurrent-1",
        appStoreConnectAppId: xenonAscAppId,
        bundleId: xenonBundleId,
        buildId: "build-xenon-c1",
        appVersion: "2.5.0",
        buildVersion: "110",
        comment: "Concurrent delivery check",
        email: "concurrent@example.test",
        deviceModel: "iPhone17,1",
        osVersion: "18.4",
        createdDate: "2026-12-16T12:20:00Z",
        screenshotUrl: "https://apple-cdn.example/signed/c1.png?sig=secret",
      },
    ]);

    // Hold the first Apple build fetch on a deferred gate while a second duplicate webhook arrives.
    let releaseGate!: () => void;
    const gateEntered = new Promise<void>((resolve) => {
      const baseFetch = apple.fetchMock.getMockImplementation()!;
      let gated = false;
      apple.fetchMock.mockImplementation(async (input, init) => {
        const url =
          typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
        if (!gated && url.includes("/v1/builds/build-xenon-c1")) {
          gated = true;
          resolve();
          await new Promise<void>((done) => {
            releaseGate = done;
          });
        }
        return await baseFetch(input, init);
      });
    });

    vi.stubGlobal("fetch", apple.fetchMock);
    const backend = convexTest(schema, modules);

    const eventOne = webhookEvent(
      "betaFeedbackScreenshotSubmissionCreated",
      "shot-concurrent-1",
      randomUUID(),
    );
    const eventTwo = webhookEvent(
      "betaFeedbackScreenshotSubmissionCreated",
      "shot-concurrent-1",
      randomUUID(),
    );

    const [resOne, resTwo] = await Promise.all([
      backend.fetch("/v1/apps/xenon/testflight", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-apple-signature": signAppleWebhook(eventOne, xenonWebhookSecret),
        },
        body: eventOne,
      }),
      backend.fetch("/v1/apps/xenon/testflight", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-apple-signature": signAppleWebhook(eventTwo, xenonWebhookSecret),
        },
        body: eventTwo,
      }),
    ]);
    expect([resOne.status, resTwo.status]).toEqual([202, 202]);

    vi.runOnlyPendingTimers();
    await gateEntered;
    // Trigger sweep while fetch is still actively leased: must not start a duplicate fetch.
    const activeSweep = await backend.mutation(internal.testflight.sweepPending, {});
    expect(activeSweep.scheduledFetches).toBe(0);
    releaseGate();
    await backend.finishAllScheduledFunctions(vi.runAllTimers);

    const pendingRes = await backend.fetch("/v1/feedback/pending?limit=50&appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    const pending = (await pendingRes.json()) as { reports: Array<{ reportId: string }> };
    expect(pending.reports).toHaveLength(1);
    const reportId = pending.reports[0]!.reportId;

    // Simulate an ambiguous DELETE where Apple actually deleted the submission before returning 503.
    const baseFetch = apple.fetchMock.getMockImplementation()!;
    let ambiguousOnce = false;
    apple.fetchMock.mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (
        !ambiguousOnce &&
        (init?.method ?? "GET").toUpperCase() === "DELETE" &&
        url.endsWith("/betaFeedbackScreenshotSubmissions/shot-concurrent-1")
      ) {
        ambiguousOnce = true;
        apple.byKey.get("screenshot:shot-concurrent-1")!.deleted = true;
        return new Response("gateway timeout after delete", { status: 504 });
      }
      return await baseFetch(input, init);
    });

    const ackRes = await backend.fetch(`/v1/feedback/${reportId}/ack`, {
      method: "POST",
      headers: { authorization: `Bearer ${operatorToken}`, "content-type": "application/json" },
      body: JSON.stringify({
        ticketKey: "XENIN-200",
        verification: {
          ticketId: "ticket-200",
          kanvilProjectId: "xenon-inbox",
          verifiedAt: now,
          attachments: [
            {
              name: "attachment-0.png",
              contentType: "image/png",
              bytes: 123,
              sha256: createHash("sha256").update("sanitized-c1").digest("hex"),
            },
          ],
          crashLogStatus: "not_applicable",
        },
      }),
    });
    expect(ackRes.status).toBe(200);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);

    // Reconciled immediately to cleaned with zero pending/failed cleanup.
    const tfStatusRes = await backend.fetch("/v1/testflight/status?appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    expect(await tfStatusRes.json()).toEqual({
      pendingFetch: 0,
      failedFetch: 0,
      pendingCleanup: 0,
      failedCleanup: 0,
      items: [],
    });

    // Advance 8 days so delivered feedbackReports are pruned while cleaned testflightSubmissions stay
    // for 30 days, then replay the webhook: must NEVER recreate the delivered ticket.
    vi.setSystemTime(now + 8 * 24 * 60 * 60 * 1_000);
    await backend.mutation(internal.cleanup.prune, {});

    const postPruneReplay = webhookEvent(
      "betaFeedbackScreenshotSubmissionCreated",
      "shot-concurrent-1",
      randomUUID(),
    );
    expect(
      (
        await backend.fetch("/v1/apps/xenon/testflight", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-apple-signature": signAppleWebhook(postPruneReplay, xenonWebhookSecret),
          },
          body: postPruneReplay,
        })
      ).status,
    ).toBe(202);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    expect(
      await backend.query(api.feedback.pendingSignal, { token: operatorToken, appId: "xenon" }),
    ).toEqual([]);
  });

  it("recovers ready TestFlight submissions when retention pruning expires queued evidence or reports", async () => {
    const apple = createFakeAppleApi([
      {
        type: "screenshot",
        id: "shot-expire-7d",
        appStoreConnectAppId: xenonAscAppId,
        bundleId: xenonBundleId,
        buildId: "build-xenon-exp",
        appVersion: "2.6.0",
        buildVersion: "120",
        comment: "Bridge offline for a week",
        email: "offline@example.test",
        deviceModel: "iPhone17,1",
        osVersion: "18.4",
        createdDate: "2026-12-16T12:30:00Z",
        screenshotUrl: "https://apple-cdn.example/signed/expire-7d.png?sig=secret",
      },
      {
        type: "crash",
        id: "crash-expire-30d",
        appStoreConnectAppId: xenonAscAppId,
        bundleId: xenonBundleId,
        buildId: "build-xenon-exp",
        appVersion: "2.6.0",
        buildVersion: "120",
        comment: "Bridge offline for a month",
        email: "offline@example.test",
        deviceModel: "iPhone17,1",
        osVersion: "18.4",
        createdDate: "2026-12-16T12:31:00Z",
        crashLogText: null,
      },
    ]);
    vi.stubGlobal("fetch", apple.fetchMock);
    const backend = convexTest(schema, modules);

    const shotEvent = webhookEvent("betaFeedbackScreenshotSubmissionCreated", "shot-expire-7d");
    const crashEvent = webhookEvent("betaFeedbackCrashSubmissionCreated", "crash-expire-30d");
    expect(
      (
        await backend.fetch("/v1/apps/xenon/testflight", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-apple-signature": signAppleWebhook(shotEvent, xenonWebhookSecret),
          },
          body: shotEvent,
        })
      ).status,
    ).toBe(202);
    expect(
      (
        await backend.fetch("/v1/apps/xenon/testflight", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-apple-signature": signAppleWebhook(crashEvent, xenonWebhookSecret),
          },
          body: crashEvent,
        })
      ).status,
    ).toBe(202);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);

    // Bridge stays offline for 8 days: prune expires stored screenshot blobs, resets the screenshot
    // submission for re-fetch instead of stranding it as missing, and keeps the crash report intact.
    const dayMs = 24 * 60 * 60 * 1_000;
    vi.setSystemTime(now + 8 * dayMs);
    await backend.mutation(internal.cleanup.prune, {});

    const statusAfter7dRes = await backend.fetch("/v1/testflight/status?appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    const statusAfter7d = (await statusAfter7dRes.json()) as {
      failedFetch: number;
      items: Array<{ submissionId: string; status: string; lastError?: string }>;
    };
    expect(statusAfter7d.failedFetch).toBe(1);
    expect(statusAfter7d.items).toEqual([
      expect.objectContaining({
        submissionId: "shot-expire-7d",
        status: "fetch_failed",
        lastError: "queued_evidence_expired",
      }),
    ]);

    // Scheduled re-fetch restores fresh stored screenshot bytes on the queue.
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
    const pendingAfter7dRes = await backend.fetch("/v1/feedback/pending?limit=50&appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    const pendingAfter7d = (await pendingAfter7dRes.json()) as {
      reports: Array<{
        payload: { testflight?: { submissionId: string } };
        attachments: Array<{ status: string }>;
      }>;
    };
    const refreshedShot = pendingAfter7d.reports.find(
      (r) => r.payload.testflight?.submissionId === "shot-expire-7d",
    );
    expect(refreshedShot?.attachments).toEqual([expect.objectContaining({ status: "stored" })]);

    // Advance past 30 days from original receipt: pruning expires the 30-day-old pending crash report
    // and resets its submission to fetch_failed so it also recovers automatically instead of being lost.
    vi.setSystemTime(now + 31 * dayMs);
    await backend.mutation(internal.cleanup.prune, {});
    await backend.finishAllScheduledFunctions(vi.runAllTimers);

    const pendingAfter30dRes = await backend.fetch("/v1/feedback/pending?limit=50&appId=xenon", {
      headers: { authorization: `Bearer ${operatorToken}` },
    });
    const pendingAfter30d = (await pendingAfter30dRes.json()) as {
      reports: Array<{ payload: { testflight?: { submissionId: string } } }>;
    };
    expect(pendingAfter30d.reports.map((r) => r.payload.testflight?.submissionId).sort()).toEqual([
      "crash-expire-30d",
      "shot-expire-7d",
    ]);
  });
});
