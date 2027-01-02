import { createHash, randomUUID } from "node:crypto";
import { afterEach, beforeEach, expect, vi } from "vitest";
import { convexTest } from "convex-test";
import schema from "../convex/schema";
import {
  createAuthority,
  createDevice,
  type AttestOptions,
  type Authority,
} from "./appAttestDevice";

const modules = import.meta.glob("../convex/**/*.ts");
export const operatorToken = "synthetic-operator-token";
const operatorHash = createHash("sha256").update(operatorToken).digest("hex");
export const xenonAppleId = "TEAM123456.dev.kil.xenon";
export const leonidaAppleId = "TEAM123456.dev.kil.leonidaatlas";
export const now = 1_800_000_000_000;

export const appsConfig = (anonymousXenon = true) =>
  JSON.stringify([
    { appId: "xenon", appleAppIds: [xenonAppleId], anonymousVerifiedReports: anonymousXenon },
    { appId: "leonida", appleAppIds: [leonidaAppleId] },
  ]);

let authority: Authority;

beforeEach(async () => {
  vi.useFakeTimers({ now });
  authority = await createAuthority(now);
  vi.stubEnv("FEEDBACK_OPERATOR_TOKEN_SHA256", operatorHash);
  vi.stubEnv("INTAKE_CLIENT_ADDRESS_SOURCE", undefined);
  vi.stubEnv("RATE_LIMIT_IP_PEPPER", undefined);
  vi.stubEnv("INTAKE_APPS_JSON", appsConfig());
  vi.stubEnv("APP_ATTEST_ALLOW_DEVELOPMENT", undefined);
  trustAuthority(authority);
  vi.stubEnv("FEEDBACK_ATTACHMENTS_DISABLED", undefined);
  vi.stubEnv("FEEDBACK_TOKEN_ISSUER_KEYS_XENON", undefined);
  vi.stubEnv("FEEDBACK_TOKEN_ISSUER_KEYS_LEONIDA", undefined);
});

export function trustAuthority(issuer: Authority) {
  vi.stubEnv("APP_ATTEST_ROOT_CA_DER_BASE64", Buffer.from(issuer.root).toString("base64"));
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.useRealTimers();
});

export function makeReport(overrides: Record<string, unknown> = {}) {
  return {
    requestId: randomUUID(),
    installId: randomUUID(),
    kind: "bug",
    title: "Dark Page inverts photo",
    body: "Photo turned negative on example.com.",
    client: {
      platform: "ios",
      appVersion: "1.0.0",
      osVersion: "iOS 18.2",
      deviceModel: "iPhone18,1",
    },
    diagnostics: "Shields: standard\nDark Page: on",
    ...overrides,
  };
}

export function createBackend(
  transactionLimits?: Parameters<typeof convexTest>[0]["transactionLimits"],
) {
  return convexTest({ schema, modules, transactionLimits });
}
export type Backend = ReturnType<typeof createBackend>;

export async function registration(
  backend: Backend,
  {
    appSlug = "xenon",
    issuer = authority,
    ...options
  }: AttestOptions & { appSlug?: string; issuer?: Authority } = {},
) {
  const device = await createDevice();
  const challengeRes = await backend.fetch(`/v1/apps/${appSlug}/attest/challenge`, {
    method: "POST",
  });
  expect(challengeRes.status).toBe(200);
  const { challenge } = (await challengeRes.json()) as { challenge: string };

  const attestation = await device.attest(issuer, challenge, Date.now(), {
    appId: xenonAppleId,
    ...options,
  });
  const register = (encoded = attestation, keyId = device.keyId) =>
    backend.fetch(`/v1/apps/${appSlug}/attest/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ keyId, challenge, attestation: encoded }),
    });
  return { device, register, attestation };
}
export async function registerDevice(
  backend: Backend,
  appSlug: string,
  appleAppId: string,
  options: AttestOptions = {},
) {
  const { device, register } = await registration(backend, {
    ...options,
    appSlug,
    appId: appleAppId,
  });
  expect((await register()).status).toBe(200);
  /** POST signed by the attested key, as clients that predate tokens also send their reports. */
  async function post(route: string, payload: unknown, headers: Record<string, string> = {}) {
    const body = JSON.stringify(payload);
    const path = `/v1/apps/${appSlug}/${route}`;
    const bodyHash = createHash("sha256").update(body).digest("base64url");
    const assertion = await device.assert(`POST\n${path}\n${bodyHash}`, { appId: appleAppId });
    return await backend.fetch(path, {
      method: "POST",
      headers: {
        "x-feedback-key-id": device.keyId,
        ...headers,
        "content-type": "application/json",
        "x-feedback-assertion": assertion,
      },
      body,
    });
  }
  return {
    device,
    post,
    submit: (payload: unknown, headers?: Record<string, string>) =>
      post("feedback", payload, headers),
  };
}

export async function storedReports(backend: Backend, appSlug: string) {
  const rows = await backend.run(async (ctx) => await ctx.db.query("feedbackReports").collect());
  return rows.filter((row) => row.appSlug === appSlug);
}

export async function expectError(response: Response, status: number, error: string) {
  expect(response.status).toBe(status);
  expect(await response.json()).toEqual({ error });
}

export function diagnostics(frames: string[] = []) {
  return [
    {
      kind: "crash",
      start: "2026-12-10T00:00:00Z",
      end: "2026-12-10T01:00:00Z",
      build: "42",
      frames,
    },
  ];
}

export const png = Buffer.from("89504e470d0a1a0a0102", "hex");
export function imageAttachment(bytes = png) {
  return {
    contentType: "image/png" as const,
    bytes: bytes.length,
    sha256: createHash("sha256").update(bytes).digest("hex"),
  };
}

export function upload(
  backend: Backend,
  reportId: string,
  token: string,
  body = png,
  length = body.length,
) {
  return backend.fetch(`/v1/apps/xenon/feedback/${reportId}/attachments/0`, {
    method: "PUT",
    headers: { authorization: `Bearer ${token}`, "content-length": String(length) },
    body,
  });
}
