import { createHash, createHmac, generateKeyPairSync, randomUUID } from "node:crypto";
import { convexTest } from "convex-test";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { api, internal } from "../convex/_generated/api";
import type { FunctionReturnType } from "convex/server";
import { downloadTestFlightScreenshot } from "../convex/lib/appleApi";
import { redactCrashLog, sanitizeComment } from "../convex/lib/testflight";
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

function appsConfig(options?: {
  xenonEnabled?: boolean;
  leonidaEnabled?: boolean;
  webhookSecret?: string;
}) {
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
        webhookSecret: options?.webhookSecret,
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
  timestamp?: number,
) {
  const eventId = randomUUID();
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
      attributes: {
        timestamp: timestamp === undefined ? undefined : new Date(timestamp).toISOString(),
      },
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
  const deleteFailures = new Map<
    string,
    Array<"error" | "still_present" | "confirm_error" | "deleted_timeout">
  >();
  const screenshotFailures = new Map<string, number>();

  const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    init?.signal?.throwIfAborted();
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
        if (queuedFailure === "deleted_timeout" && item) {
          item.deleted = true;
          return new Response("gateway timeout after delete", { status: 504 });
        }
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
                build: parsed.searchParams.get("include")?.split(",").includes("build")
                  ? { data: { type: "builds", id: item.buildId } }
                  : undefined,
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

const screenshotSignedUrl =
  "https://apple-cdn.example/signed/xenon-shot.png?token=secret-signed-asset-token";
const shot: FakeAppleSubmission = {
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
};
const leonida: FakeAppleSubmission = {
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
};
const crash: FakeAppleSubmission = {
  ...shot,
  type: "crash",
  id: "crash-missing-log",
  crashLogText: null,
};
const day = 86_400_000;
const operator = { authorization: "Bearer " + operatorToken };

function setup(...submissions: FakeAppleSubmission[]) {
  const backend = convexTest(schema, modules);
  const apple = createFakeAppleApi(submissions.map((item) => ({ ...item })));
  vi.stubGlobal("fetch", apple.fetchMock);
  const post = (
    body: string,
    app = "xenon",
    secret = app === "xenon" ? xenonWebhookSecret : leonidaWebhookSecret,
  ) =>
    backend.fetch("/v1/apps/" + app + "/testflight", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-apple-signature": signAppleWebhook(body, secret),
      },
      body,
    });
  const submit = async (item: FakeAppleSubmission, app = "xenon") => {
    const event =
      item.type === "screenshot"
        ? "betaFeedbackScreenshotSubmissionCreated"
        : "betaFeedbackCrashSubmissionCreated";
    expect((await post(webhookEvent(event, item.id), app)).status).toBe(202);
  };
  const step = async () => {
    vi.runOnlyPendingTimers();
    await backend.finishInProgressScheduledFunctions();
  };
  const drain = () => backend.finishAllScheduledFunctions(vi.runAllTimers);
  const state = () => backend.run(({ db }) => db.query("testflightSubmissions").unique());
  const signal = () =>
    backend.query(api.feedback.pendingSignal, { token: operatorToken, appId: "xenon" });
  const read = async (path: string) => {
    const response = await backend.fetch(path, { headers: operator });
    expect(response.status).toBe(200);
    return response;
  };
  const queue = async () => (await read("/v1/feedback/queue-status?appId=xenon")).json();
  const status = async () => (await read("/v1/testflight/status?appId=xenon")).json();
  const pending = async (
    app = "xenon",
  ): Promise<FunctionReturnType<typeof internal.feedback.listPending>> => {
    const response = await read("/v1/feedback/pending?limit=50&appId=" + app);
    return (await response.json()).reports;
  };
  const ack = (reportId: string, verification?: object) =>
    backend.fetch("/v1/feedback/" + reportId + "/ack", {
      method: "POST",
      headers: { ...operator, "content-type": "application/json" },
      body: JSON.stringify({ ticketKey: "XENIN-99", verification }),
    });
  const verify = async (item: FakeAppleSubmission) => {
    const report = (await pending()).find((r) => r.payload.testflight?.submissionId === item.id)!;
    const response = await ack(report.reportId, {
      ticketId: "ticket-99",
      kanvilProjectId: "xenon-inbox",
      verifiedAt: now,
      attachments:
        item.type === "screenshot"
          ? [
              {
                name: "attachment-0.png",
                contentType: "image/png",
                bytes: 123,
                sha256: createHash("sha256").update("sanitized-png").digest("hex"),
              },
            ]
          : [],
      crashLogStatus: item.type === "screenshot" ? "not_applicable" : "absent",
    });
    expect(response.status).toBe(200);
  };
  return {
    backend,
    apple,
    post,
    submit,
    step,
    drain,
    state,
    signal,
    read,
    queue,
    status,
    pending,
    ack,
    verify,
  };
}

describe("TestFlight webhooks", () => {
  it.each([
    ["testflight:xenon:global", 198, "xenon"],
    ["testflight:all:global", 498, "leonida"],
  ] as const)(
    "limits new deliveries at %s and allows retries after reset",
    async (key, attempts, app) => {
      const { backend, post } = setup();
      await backend.run(({ db }) =>
        db.insert("rateLimits", { key, attempts, windowStartedAt: now - day + 1_001 }),
      );
      const event = (id: string) => webhookEvent("betaFeedbackCrashSubmissionCreated", id);
      expect((await post(event("first"))).status).toBe(202);
      expect(await (await post(event("first"))).json()).toMatchObject({ status: "duplicate" });
      expect((await post(event("last"), app)).status).toBe(202);
      const retry = event("retry");
      const limited = await post(retry, app);
      expect(limited.status).toBe(429);
      expect(await limited.json()).toEqual({ error: "rate_limited" });
      expect(limited.headers.get("retry-after")).toBe("2");
      expect((await post(event("first"))).status).toBe(202);
      expect(
        await backend.run(({ db }) => db.system.query("_scheduled_functions").collect()),
      ).toHaveLength(2);
      vi.setSystemTime(now + 1_001);
      expect(await (await post(retry, app)).json()).toMatchObject({ status: "accepted" });
    },
  );

  it.each([
    ["stale", now - 7 * day - 1, now - 7 * day],
    ["future", now + 300_001, now + 300_000],
  ] as const)(
    "refuses a %s timestamp but accepts the exact boundary",
    async (_, outside, boundary) => {
      const { post, state } = setup();
      const event = (at: number) =>
        webhookEvent("betaFeedbackCrashSubmissionCreated", crash.id, at);
      const denied = await post(event(outside));
      expect(denied.status).toBe(401);
      expect(await denied.json()).toEqual({ error: "unauthorized" });
      expect(await state()).toBeNull();
      expect((await post(event(boundary))).status).toBe(202);
      expect(await state()).toMatchObject({ submissionId: crash.id });
    },
  );

  it("requires an environment secret even for a signed event without a timestamp", async () => {
    const { post, state } = setup();
    vi.stubEnv("INTAKE_APPS_JSON", appsConfig({ webhookSecret: xenonWebhookSecret }));
    vi.stubEnv("TESTFLIGHT_WEBHOOK_SECRET_XENON", undefined);
    const event = webhookEvent("betaFeedbackCrashSubmissionCreated", crash.id);
    expect((await post(event)).status).toBe(404);
    expect(await state()).toBeNull();
    vi.stubEnv("TESTFLIGHT_WEBHOOK_SECRET_XENON", xenonWebhookSecret);
    expect((await post(event)).status).toBe(202);
    expect(await state()).toMatchObject({ submissionId: crash.id });
  });

  it("accepts a signed ping without enqueuing intake", async () => {
    const { post, state, signal } = setup();
    expect((await post(webhookEvent("webhookPingCreated"))).status).toBe(200);
    expect(await state()).toBeNull();
    expect(await signal()).toEqual([]);
  });

  it.each([
    [
      "wrong app secret",
      webhookEvent("betaFeedbackScreenshotSubmissionCreated", shot.id),
      leonidaWebhookSecret,
      401,
    ],
    ["malformed JSON", "{not-json", xenonWebhookSecret, 400],
    [
      "unsupported event",
      webhookEvent("appStoreVersionAppVersionStateUpdated"),
      xenonWebhookSecret,
      400,
    ],
  ] as const)("refuses %s before enqueue", async (_, body, secret, expected) => {
    const { post, state } = setup();
    expect((await post(body, "xenon", secret)).status).toBe(expected);
    expect(await state()).toBeNull();
  });

  it.each([
    ["TESTFLIGHT_INTAKE_DISABLED", "1", 503],
    ["INTAKE_APPS_JSON", appsConfig({ xenonEnabled: false }), 404],
  ] as const)("honors %s before enqueue", async (name, value, expected) => {
    const { post, state } = setup();
    vi.stubEnv(name, value);
    expect((await post(webhookEvent("betaFeedbackCrashSubmissionCreated", crash.id))).status).toBe(
      expected,
    );
    expect(await state()).toBeNull();
  });

  it("rejects a signed submission owned by a different app without deleting it", async () => {
    const { submit, drain, signal, state, apple } = setup(leonida);
    await submit(leonida, "xenon");
    await drain();
    expect(await state()).toMatchObject({ status: "rejected", rejectionReason: "app_mismatch" });
    expect(await signal()).toEqual([]);
    expect(apple.byKey.get("crash:crash-leonida-1")?.deleted).not.toBe(true);
  });

  it("queues one sanitized screenshot for repeated event deliveries", async () => {
    const { submit, drain, read } = setup(shot, leonida);
    await submit(shot);
    await submit(shot);
    await submit(leonida, "leonida");
    await drain();
    const xenonText = await (await read("/v1/feedback/pending?limit=50&appId=xenon")).text();
    expect(xenonText).not.toContain("tester-xenon@example.test");
    expect(xenonText).not.toContain("tester-secret-id-99");
    expect(xenonText).not.toContain("secret-signed-asset-token");
    expect(xenonText).not.toContain(ascPrivateKeyPem);
    const xenonPending = JSON.parse(xenonText);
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
  });

  it("exports the crash log with diagnostic detail but no tester identifiers or secrets", async () => {
    const { submit, drain, pending, read } = setup(leonida);
    await submit(leonida, "leonida");
    await drain();
    const reports = await pending("leonida");
    expect(reports).toHaveLength(1);
    const [leonidaReport] = reports;
    expect(leonidaReport.hasCrashLog).toBe(true);
    expect(leonidaReport.payload.testflight?.crashLogStatus).toBe("attached");
    const crashLogText = await (
      await read("/v1/feedback/" + leonidaReport.reportId + "/crash-log")
    ).text();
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
  });

  it("does not duplicate concurrent deliveries or sweep an active fetch", async () => {
    const { submit, apple, backend, pending, drain } = setup(shot);
    const baseFetch = apple.fetchMock.getMockImplementation()!;
    const entered = Promise.withResolvers<void>();
    const gate = Promise.withResolvers<void>();
    apple.fetchMock.mockImplementation(async (input, init) => {
      if (String(input).includes("/v1/builds/" + shot.buildId)) {
        entered.resolve();
        await gate.promise;
      }
      return baseFetch(input, init);
    });
    await Promise.all([submit(shot), submit(shot)]);
    vi.runOnlyPendingTimers();
    await entered.promise;
    try {
      expect((await backend.mutation(internal.testflight.sweepPending, {})).scheduledFetches).toBe(
        0,
      );
    } finally {
      gate.resolve();
      await drain();
    }
    expect(await pending()).toHaveLength(1);
  });
});

describe("TestFlight retrieval", () => {
  it("reuses one Apple JWT per action across retrieval and cleanup", async () => {
    const { submit, step, verify, apple } = setup(crash);
    await submit(crash);
    await step();
    vi.setSystemTime(now + 1_000);
    await verify(crash);
    await step();

    const tokens = apple.fetchMock.mock.calls.map(([, init]) =>
      new Headers(init?.headers).get("authorization"),
    );
    expect(tokens).toHaveLength(5);
    const [retrieval, , , cleanup] = tokens;
    expect(retrieval).not.toBe(cleanup);
    expect(tokens).toEqual([retrieval, retrieval, retrieval, cleanup, cleanup]);
    for (const token of [retrieval, cleanup]) {
      const { iat, exp } = JSON.parse(Buffer.from(token!.split(".")[1], "base64url").toString());
      expect(exp - iat).toBe(600);
    }
  });

  it.each([{}, { data: { relationships: { build: { data: {} } } } }])(
    "retries incomplete Apple build metadata %#",
    async (payload) => {
      const { submit, apple, step, state, drain, pending } = setup(shot);
      apple.fetchMock.mockResolvedValueOnce(Response.json(payload));
      await submit(shot);
      await step();
      expect(await state()).toMatchObject({
        status: "fetch_failed",
        lastError: "apple_missing_build_relationship",
        nextAttemptAt: now + 60_000,
      });
      await drain();
      expect(await pending()).toHaveLength(1);
    },
  );

  it.each([
    [30_000, "apple_network_error"],
    [60_000, "screenshot_network_error"],
  ] as const)("retries after the %i ms request deadline", async (deadline, lastError) => {
    const { submit, step, state, drain, pending } = setup(shot);
    const timeout = vi
      .spyOn(AbortSignal, "timeout")
      .mockImplementation((ms) =>
        ms === deadline
          ? AbortSignal.abort(new DOMException("Request timed out", "TimeoutError"))
          : new AbortController().signal,
      );
    try {
      await submit(shot);
      await step();
      expect(await state()).toMatchObject({ status: "fetch_failed", lastError });
    } finally {
      timeout.mockRestore();
    }
    await drain();
    expect(await pending()).toHaveLength(1);
  });

  it.each(["apple_network_error", "screenshot_network_error"])(
    "records %s when the response stream aborts",
    async (lastError) => {
      const { submit, apple, step, state, drain, pending } = setup(shot);
      const fetch = apple.fetchMock.getMockImplementation()!;
      apple.fetchMock.mockImplementation(async (input, init) => {
        if ((input === screenshotSignedUrl) !== (lastError === "screenshot_network_error"))
          return fetch(input, init);
        return new Response(
          new ReadableStream({
            start(controller) {
              controller.error(new DOMException("Aborted", "AbortError"));
            },
          }),
        );
      });
      await submit(shot);
      await step();
      expect(await state()).toMatchObject({ status: "fetch_failed", lastError });
      apple.fetchMock.mockImplementation(fetch);
      await drain();
      expect(await pending()).toHaveLength(1);
    },
  );

  it.each([
    "127.0.0.1",
    "[::1]",
    "localhost",
    "localhost.",
    "printer",
    "printer.local",
    "app.localhost",
  ])("refuses screenshot host %s before fetching", async (host) => {
    const { apple } = setup(shot);
    expect(await downloadTestFlightScreenshot("https://" + host + "/image")).toEqual({
      status: "error",
      code: "invalid_screenshot_url",
    });
    expect(apple.calls).toEqual([]);
    expect(await downloadTestFlightScreenshot(screenshotSignedUrl)).toMatchObject({ status: "ok" });
  });

  it("downloads unlisted public screenshots and logs only the hostname", async () => {
    setup(shot);
    const warning = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      expect(await downloadTestFlightScreenshot(screenshotSignedUrl)).toMatchObject({
        status: "ok",
      });
      expect(warning.mock.calls).toEqual([["apple-cdn.example"]]);
    } finally {
      warning.mockRestore();
    }
  });

  it("marks a missing crash log absent only after Apple confirms it", async () => {
    const { submit, drain, pending } = setup(crash);
    await submit(crash);
    await drain();
    const reports = await pending();
    expect(reports).toHaveLength(1);
    expect(reports[0].hasCrashLog).toBeUndefined();
    expect(reports[0].payload.testflight?.crashLogStatus).toBe("absent");
  });

  it.each([500, 503])("retries a crash log HTTP %i instead of reporting absence", async (code) => {
    const { submit, step, state, pending, apple, drain } = setup({
      ...crash,
      crashLogStatus: code,
      crashLogText: "EXC_BAD_ACCESS",
    });
    await submit(crash);
    await step();
    expect(await state()).toMatchObject({
      status: "fetch_failed",
      lastError: "apple_crashlog_http_" + code,
      nextAttemptAt: now + 60_000,
    });
    expect(await pending()).toEqual([]);
    apple.byKey.get("crash:" + crash.id)!.crashLogStatus = 200;
    await drain();
    expect(await pending()).toMatchObject([
      { hasCrashLog: true, payload: { testflight: { crashLogStatus: "attached" } } },
    ]);
  });

  it("retries a missing Apple submission twice and rejects the third 404", async () => {
    const { submit, step, state, pending, apple, drain } = setup();
    await submit(shot);
    await step();
    expect(await state()).toMatchObject({
      status: "fetch_failed",
      attempts: 1,
      lastError: "apple_http_404",
      nextAttemptAt: now + 60_000,
    });
    await step();
    expect(await state()).toMatchObject({
      status: "fetch_failed",
      attempts: 2,
      lastError: "apple_http_404",
      nextAttemptAt: now + 180_000,
    });
    await step();
    expect(await state()).toMatchObject({
      status: "rejected",
      rejectionReason: "submission_not_found",
      attempts: 3,
    });
    expect((await state())?.nextAttemptAt).toBeUndefined();
    await drain();
    expect(apple.calls).toHaveLength(3);
    expect(await pending()).toEqual([]);
  });

  it("records missing Apple credentials before requesting a submission", async () => {
    const { submit, step, state, apple, pending } = setup(shot);
    vi.stubEnv("APP_STORE_CONNECT_PRIVATE_KEY", undefined);
    await submit(shot);
    await step();
    expect(await state()).toMatchObject({
      status: "fetch_failed",
      lastError: "missing_apple_credentials",
    });
    expect(apple.calls).toEqual([]);
    expect(await pending()).toEqual([]);
  });

  it.each([
    ["missing_screenshot_assets", { screenshotCount: 0 }],
    ["invalid_screenshot_url", { screenshotUrl: "http://cdn.example/shot.png" }],
    ["screenshot_unsupported_type", { screenshotBytes: Buffer.from("not an image") }],
  ] as const)("defers unsafe or unavailable screenshots (%s)", async (lastError, overrides) => {
    const { submit, step, state, pending } = setup({ ...shot, ...overrides });
    await submit(shot);
    await step();
    expect(await state()).toMatchObject({
      status: "fetch_failed",
      lastError,
      nextAttemptAt: now + 60_000,
    });
    expect(await pending()).toEqual([]);
  });

  it("queues a screenshot after the CDN recovers", async () => {
    const { submit, apple, step, queue, drain, signal } = setup(shot);
    apple.screenshotFailures.set(shot.id, 1);
    await submit(shot);
    await step();
    expect(await queue()).toMatchObject({ failureStage: "apple_fetch" });
    await drain();
    expect(await signal()).toHaveLength(1);
  });

  it("truncates a 2 MiB log before a partial UTF-8 code point", () => {
    const suffix = "\n[TRUNCATED]\n";
    const limit = 2 * 1024 * 1024;
    const prefix = " ".repeat(limit - suffix.length - 2);
    const log = redactCrashLog(prefix + "💥".repeat(8));
    expect(Buffer.byteLength(log)).toBe(limit - 2);
    expect(log.endsWith(" " + suffix)).toBe(true);
    expect(log).not.toContain("\uFFFD");
  });

  it("redacts tester email and credentials identically in comments and crash logs", () => {
    // A single-label domain requires the supplied address even in a crash log.
    const testerEmail = "tester+tag@local";
    const text =
      "Contact TESTER+tag@local or other@example.org https://cdn.example/file?sig=private Bearer abcdefgh eyJ12345678.abcdefgh.ijklmnop";
    const expected =
      "Contact [REDACTED_EMAIL] or [REDACTED_EMAIL] [REDACTED_URL] Bearer [REDACTED_CREDENTIAL] [REDACTED_CREDENTIAL]";
    expect(sanitizeComment(text, testerEmail)).toBe(expected);
    expect(redactCrashLog(text, [testerEmail])).toBe(expected);
  });
});

describe("TestFlight cleanup", () => {
  it("requires verification and confirms only the acknowledged app's deletion with a fresh GET", async () => {
    const { submit, drain, pending, ack, verify, apple } = setup(shot, leonida);
    await submit(shot);
    await submit(leonida, "leonida");
    await drain();
    const [report] = await pending();
    expect((await ack(report.reportId)).status).toBe(400);
    await drain();
    expect(apple.byKey.get("screenshot:shot-xenon-1")?.deleted).not.toBe(true);
    await verify(shot);
    await drain();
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
  });

  it("reports missing credentials without attempting Apple cleanup", async () => {
    const { submit, verify, step, state, apple } = setup(shot);
    await submit(shot);
    await step();
    vi.stubEnv("APP_STORE_CONNECT_KEY_ID", undefined);
    await verify(shot);
    await step();
    expect(await state()).toMatchObject({
      status: "cleanup_failed",
      lastError: "missing_apple_credentials",
    });
    expect(apple.calls.some((call) => call.method === "DELETE")).toBe(false);
  });

  it("surfaces failed cleanup until retries confirm absence after an interrupted read", async () => {
    const { submit, verify, step, apple, queue, status, drain, state } = setup(crash);
    apple.deleteFailures.set(crash.id, ["error", "still_present", "confirm_error"]);
    await submit(crash);
    await step();
    await verify(crash);
    await step();
    const statusMid = await queue();
    expect(statusMid.failureStage).toBe("apple_cleanup");
    expect(statusMid.testflight?.pendingCleanup).toBeGreaterThanOrEqual(1);
    expect(statusMid.testflight?.failedCleanup).toBe(1);
    const tfStatus = await status();
    expect(tfStatus.failedCleanup).toBe(1);
    expect(tfStatus.items).toEqual([
      expect.objectContaining({
        submissionId: "crash-missing-log",
        status: "cleanup_failed",
        ticketKey: "XENIN-99",
      }),
    ]);

    await step();
    expect(await state()).toMatchObject({
      status: "cleanup_failed",
      lastError: "still_present_after_delete",
    });
    await step();
    expect(await state()).toMatchObject({ status: "cleanup_verifying" });
    await drain();
    expect(apple.byKey.get("crash:crash-missing-log")?.deleted).toBe(true);
    expect(await queue()).toEqual({
      oldestPendingCreatedAt: null,
      lastSuccessfulDeliveryAt: now,
      failureStage: null,
    });
  });

  it("reconciles a timeout after successful deletion without a second DELETE", async () => {
    const { submit, verify, step, apple, status, state } = setup(shot);
    apple.deleteFailures.set(shot.id, ["deleted_timeout"]);
    await submit(shot);
    await step();
    await verify(shot);
    await step();
    expect(await state()).toMatchObject({ status: "cleaned" });
    expect(apple.calls.filter((call) => call.method === "DELETE")).toHaveLength(1);
    expect(await status()).toEqual({
      pendingFetch: 0,
      failedFetch: 0,
      pendingCleanup: 0,
      failedCleanup: 0,
      items: [],
    });
  });

  it.each([0, 8])("suppresses replay %i days after verified cleanup", async (days) => {
    const { submit, drain, verify, backend, signal, state, apple } = setup(shot);
    await submit(shot);
    await drain();
    await verify(shot);
    await drain();
    vi.setSystemTime(now + days * day);
    await backend.mutation(internal.cleanup.prune, {});
    expect(await backend.run(({ db }) => db.query("feedbackReports").collect())).toHaveLength(
      days ? 0 : 1,
    );
    apple.calls.length = 0;
    await submit(shot);
    await drain();
    expect(await signal()).toEqual([]);
    expect(apple.calls).toEqual([]);
    expect(await state()).toMatchObject({ status: "cleaned" });
  });
});

describe("TestFlight recovery", () => {
  it.each([crash, leonida])(
    "prevents a stale fetch from publishing or rejecting $id after reclaim",
    async (item) => {
      const { backend, apple, submit, step, state, pending } = setup(item);
      await submit(item);
      const testflightId = (await state())!._id;
      const fetch = apple.fetchMock.getMockImplementation()!;
      apple.fetchMock.mockImplementationOnce(async (input, init) => {
        vi.setSystemTime((await state())!.leaseUntil!);
        await backend.mutation(internal.testflight.beginFetch, { testflightId, now: Date.now() });
        return fetch(input, init);
      });
      await step();
      expect(await state()).toMatchObject({
        status: "fetching",
        attempts: 2,
        leaseUntil: Date.now() + 300_000,
      });
      expect(await pending()).toEqual([]);
    },
  );

  it.each([404, 503])("ignores stale cleanup confirmation HTTP %i after reclaim", async (code) => {
    const { backend, apple, submit, verify, step, state } = setup(shot);
    await submit(shot);
    await step();
    await verify(shot);
    const testflightId = (await state())!._id;
    const fetch = apple.fetchMock.getMockImplementation()!;
    apple.fetchMock.mockImplementationOnce(fetch).mockImplementationOnce(async () => {
      vi.setSystemTime((await state())!.leaseUntil!);
      await backend.mutation(internal.testflight.beginCleanup, { testflightId, now: Date.now() });
      return new Response(null, { status: code });
    });
    await step();
    expect(await state()).toMatchObject({
      status: "cleanup_running",
      cleanupAttempts: 2,
      leaseUntil: Date.now() + 300_000,
    });
  });

  it("sweeps a stuck fetch after its lease expires and delivers one report", async () => {
    const { backend, submit, step, drain, state, pending } = setup(shot);
    await submit(shot);
    const testflightId = (await state())!._id;
    await backend.mutation(internal.testflight.beginFetch, { testflightId, now });
    // Drain the original scheduled action while the abandoned claim is still active.
    await step();
    expect(await state()).toMatchObject({ status: "fetching", leaseUntil: now + 300_000 });
    vi.setSystemTime(now + 300_001);
    expect(await backend.mutation(internal.testflight.sweepPending, {})).toEqual({
      scheduledFetches: 1,
      scheduledCleanups: 0,
    });
    await drain();
    expect(await state()).toMatchObject({ status: "ready", attempts: 2 });
    expect(await pending()).toMatchObject([
      { payload: { testflight: { submissionId: shot.id } }, attachments: [{ status: "stored" }] },
    ]);
  });

  it("sweeps a stuck verified cleanup only after its lease expires", async () => {
    const { backend, submit, verify, step, drain, state, apple } = setup(shot);
    await submit(shot);
    await step();
    await verify(shot);
    const testflightId = (await state())!._id;
    await backend.mutation(internal.testflight.beginCleanup, { testflightId, now });
    await step();
    expect(await state()).toMatchObject({ status: "cleanup_running", leaseUntil: now + 300_000 });
    expect((await backend.mutation(internal.testflight.sweepPending, {})).scheduledCleanups).toBe(
      0,
    );
    apple.calls.length = 0;
    vi.setSystemTime(now + 300_001);
    expect(await backend.mutation(internal.testflight.sweepPending, {})).toEqual({
      scheduledFetches: 0,
      scheduledCleanups: 1,
    });
    await drain();
    expect(await state()).toMatchObject({ status: "cleaned", cleanupAttempts: 2 });
    expect(apple.calls.map((call) => call.method)).toEqual(["GET", "DELETE", "GET"]);
    expect(apple.byKey.get("screenshot:" + shot.id)?.deleted).toBe(true);
  });

  it("refreshes expired screenshot evidence while retaining the queued crash", async () => {
    const { backend, submit, drain, pending, status } = setup(shot, crash);
    await submit(shot);
    await submit(crash);
    await drain();
    vi.setSystemTime(now + 8 * day);
    await backend.mutation(internal.cleanup.prune, {});
    const after = await status();
    expect(after.failedFetch).toBe(1);
    expect(after.items).toEqual([
      expect.objectContaining({
        submissionId: shot.id,
        status: "fetch_failed",
        lastError: "queued_evidence_expired",
      }),
    ]);
    await drain();
    const reports = await pending();
    const refreshed = reports.find((r) => r.payload.testflight?.submissionId === shot.id)!;
    expect(refreshed).toMatchObject({
      testflightReceivedAt: now,
      attachments: [{ status: "stored" }],
    });
    expect(refreshed.createdAt).toBeGreaterThanOrEqual(now + 8 * day);
    expect(await backend.run(({ db }) => db.query("feedbackAttachments").unique())).toMatchObject({
      reportId: refreshed.reportId,
      createdAt: refreshed.createdAt,
    });
    expect(reports.some((r) => r.payload.testflight?.submissionId === crash.id)).toBe(true);
  });

  it("restores both queued reports after the 30-day retention cutoff", async () => {
    const { backend, submit, drain, pending } = setup(shot, crash);
    await submit(shot);
    await submit(crash);
    await drain();
    vi.setSystemTime(now + 31 * day);
    await backend.mutation(internal.cleanup.prune, {});
    expect(await pending()).toEqual([]);
    await drain();
    expect((await pending()).map((r) => r.payload.testflight?.submissionId).sort()).toEqual([
      crash.id,
      shot.id,
    ]);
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
      const item = { ...asset, type };
      const { backend, apple, submit, state: submission } = setup(item);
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
      await submit(item);
      const testflightId = (await submission())!._id;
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
    const { backend, apple, submit, state } = setup(asset);
    await submit(asset);
    const testflightId = (await state())!._id;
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
    const budgets = await backend.run(({ db }) => db.query("rateLimits").collect());
    expect(budgets.filter((row) => row.key.startsWith("feedback-bytes:"))).toMatchObject([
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
});
