import { base64ToBytes, bytesToBase64Url, sha256Hex } from "./crypto";
import { readBoundedBody, readBoundedJson } from "./streams";
import { asObject, attachmentLimits, detectAttachmentType } from "./feedback";
import {
  maximumTestFlightScreenshots,
  truncateCodePoints,
  type TestFlightSubmissionType,
} from "./testflight";

const defaultAppleApiBase = "https://api.appstoreconnect.apple.com";
const maxApiResponseBytes = 4 * 1024 * 1024;
const maxScreenshotBytes = Math.max(...Object.values(attachmentLimits.types));

type AppleApiCredentials = {
  issuerId: string;
  keyId: string;
  privateKeyDer: Uint8Array<ArrayBuffer>;
  apiBaseUrl: string;
  // Each action reads fresh credentials, so the token never crosses action boundaries.
  jwt?: { token: string; expiresAt: number };
};

type FetchedTestFlightSubmission = {
  ownership: {
    appStoreConnectAppId: string | null;
    appBundleId: string | null;
    submissionBuildBundleId: string | null;
  };
  comment?: string;
  /** Used only ephemerally for redaction; never stored or exported. */
  testerEmail?: string;
  createdDate?: string;
  appVersion?: string;
  buildVersion?: string;
  osVersion?: string;
  deviceModel?: string;
  /** Ephemeral signed URLs for immediate download only; never stored or exported. */
  screenshotUrls: string[];
};

type FetchSubmissionResult =
  | { status: "ok"; submission: FetchedTestFlightSubmission }
  | { status: "not_found" }
  | { status: "error"; code: string };

type FetchCrashLogResult =
  | { status: "found"; logText: string }
  | { status: "absent" }
  | { status: "error"; code: string };

type DownloadScreenshotResult =
  | {
      status: "ok";
      contentType: "image/png" | "image/jpeg" | "image/heic";
      bytes: number;
      sha256: string;
      data: Uint8Array<ArrayBuffer>;
    }
  | { status: "error"; code: string };

type DeleteSubmissionResult =
  | { status: "deleted" }
  | { status: "not_found" }
  | { status: "error"; code: string };

type ConfirmAbsenceResult =
  | { status: "absent" }
  | { status: "present" }
  | { status: "error"; code: string };

function parsePrivateKeyDer(raw: string): Uint8Array<ArrayBuffer> | null {
  const normalized = raw.trim().replaceAll("\\n", "\n");
  if (!normalized) return null;
  const pemMatch = /-----BEGIN PRIVATE KEY-----([\s\S]+?)-----END PRIVATE KEY-----/u.exec(
    normalized,
  );
  if (pemMatch) {
    return base64ToBytes(pemMatch[1]!.replace(/\s+/gu, ""));
  }
  // Support base64-encoded PEM or raw PKCS#8 DER base64.
  const decoded = base64ToBytes(normalized.replace(/\s+/gu, ""));
  if (!decoded) return null;
  const maybePem = new TextDecoder().decode(decoded);
  const nestedMatch = /-----BEGIN PRIVATE KEY-----([\s\S]+?)-----END PRIVATE KEY-----/u.exec(
    maybePem,
  );
  if (nestedMatch) {
    return base64ToBytes(nestedMatch[1]!.replace(/\s+/gu, ""));
  }
  return decoded;
}

function parseApiBaseUrl(raw: string | undefined): string | null {
  const trimmed = raw?.trim();
  if (!trimmed) return defaultAppleApiBase;
  try {
    const url = new URL(trimmed);
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
      return null;
    }
    return url.href.replace(/\/+$/u, "");
  } catch {
    return null;
  }
}

export function readAppleApiCredentials(
  env: Record<string, string | undefined> = process.env,
): AppleApiCredentials | null {
  const issuerId = env.APP_STORE_CONNECT_ISSUER_ID?.trim();
  const keyId = env.APP_STORE_CONNECT_KEY_ID?.trim();
  const rawKey = env.APP_STORE_CONNECT_PRIVATE_KEY;
  const apiBaseUrl = parseApiBaseUrl(env.APP_STORE_CONNECT_API_BASE_URL);
  if (!issuerId || !keyId || !rawKey || !apiBaseUrl) return null;
  const privateKeyDer = parsePrivateKeyDer(rawKey);
  if (!privateKeyDer || privateKeyDer.byteLength < 32) return null;
  return { issuerId, keyId, privateKeyDer, apiBaseUrl };
}

async function createAppleJwt(credentials: AppleApiCredentials, now: number): Promise<string> {
  if (credentials.jwt && now < credentials.jwt.expiresAt) return credentials.jwt.token;

  const key = await crypto.subtle.importKey(
    "pkcs8",
    credentials.privateKeyDer,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const encoder = new TextEncoder();
  const iat = Math.floor(now / 1_000);
  const exp = iat + 10 * 60;
  const header = bytesToBase64Url(
    encoder.encode(JSON.stringify({ alg: "ES256", kid: credentials.keyId, typ: "JWT" })),
  );
  const payload = bytesToBase64Url(
    encoder.encode(
      JSON.stringify({
        iss: credentials.issuerId,
        iat,
        exp,
        aud: "appstoreconnect-v1",
      }),
    ),
  );
  const signingInput = `${header}.${payload}`;
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, encoder.encode(signingInput)),
  );
  const token = `${signingInput}.${bytesToBase64Url(signature)}`;
  credentials.jwt = { token, expiresAt: exp * 1_000 };
  return token;
}

function submissionPath(
  submissionType: TestFlightSubmissionType,
  submissionId: string,
  suffix = "",
): string {
  const resource =
    submissionType === "screenshot"
      ? "betaFeedbackScreenshotSubmissions"
      : "betaFeedbackCrashSubmissions";
  return `/v1/${resource}/${encodeURIComponent(submissionId)}${suffix}`;
}

function cleanString(value: unknown, maxLength: number): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  return truncateCodePoints(trimmed, maxLength);
}

async function appleFetch(
  credentials: AppleApiCredentials,
  path: string,
  operation: "json" | "delete" | "confirm",
  now: number,
) {
  const jwt = await createAppleJwt(credentials, now);
  try {
    const response = await fetch(`${credentials.apiBaseUrl}${path}`, {
      method: operation === "delete" ? "DELETE" : "GET",
      signal: AbortSignal.timeout(30_000),
      headers: {
        authorization: `Bearer ${jwt}`,
        accept: "application/json",
      },
      redirect: "error",
    });
    // The deadline can also expire after headers arrive, while reading the body.
    if (operation === "json" && response.ok) {
      return {
        status: response.status,
        ok: true,
        body: await readBoundedJson(response, maxApiResponseBytes),
      };
    }
    await response.body?.cancel();
    return { status: response.status, ok: response.ok, body: null };
  } catch {
    return null;
  }
}

async function appleFetchJson(
  credentials: AppleApiCredentials,
  path: string,
  now: number,
  errorPrefix: "apple" | "apple_build" | "apple_crashlog",
) {
  const response = await appleFetch(credentials, path, "json", now);
  if (!response) return { status: "error", code: `${errorPrefix}_network_error` } as const;
  if (!response.body) {
    if (response.status === 404) return { status: "not_found" } as const;
    return { status: "error", code: `${errorPrefix}_http_${response.status}` } as const;
  }
  const { body } = response;
  if (!body.ok) {
    const code =
      body.reason === "too_large" && errorPrefix === "apple"
        ? "apple_response_too_large"
        : `${errorPrefix}_${body.reason}`;
    return { status: "error", code } as const;
  }
  return { status: "ok", value: body.value } as const;
}

export async function fetchTestFlightSubmission(
  credentials: AppleApiCredentials,
  submissionType: TestFlightSubmissionType,
  submissionId: string,
  now: number,
): Promise<FetchSubmissionResult> {
  const subBody = await appleFetchJson(
    credentials,
    // Apple omits relationships.build.data without include=build.
    submissionPath(submissionType, submissionId, "?include=build"),
    now,
    "apple",
  );
  if (subBody.status !== "ok") return subBody;
  const subRoot = asObject(subBody.value);
  const subData = subRoot && asObject(subRoot.data);
  const subAttrs = (subData && asObject(subData.attributes)) ?? {};
  const subRels = (subData && asObject(subData.relationships)) ?? {};
  const buildRel = asObject(subRels.build);
  const buildRelData = buildRel && asObject(buildRel.data);
  const buildId = typeof buildRelData?.id === "string" ? buildRelData.id.trim() : "";
  if (!subData || !buildId) {
    return { status: "error", code: "apple_missing_build_relationship" };
  }

  // Independently resolve the build -> app and preReleaseVersion from App Store Connect.
  const buildBody = await appleFetchJson(
    credentials,
    `/v1/builds/${encodeURIComponent(buildId)}?include=app,preReleaseVersion`,
    now,
    "apple_build",
  );
  if (buildBody.status === "not_found") return { status: "error", code: "apple_build_not_found" };
  if (buildBody.status === "error") return buildBody;
  const buildRoot = asObject(buildBody.value);
  const buildData = buildRoot && asObject(buildRoot.data);
  const buildAttrs = (buildData && asObject(buildData.attributes)) ?? {};
  const buildRels = (buildData && asObject(buildData.relationships)) ?? {};
  const appRelData = asObject(asObject(buildRels.app)?.data);
  const prvRelData = asObject(asObject(buildRels.preReleaseVersion)?.data);
  const included = Array.isArray(buildRoot?.included) ? buildRoot.included : [];

  const appStoreConnectAppId =
    typeof appRelData?.id === "string" && appRelData.id.trim() ? appRelData.id.trim() : null;
  const includedApp = included
    .map(asObject)
    .find(
      (item) =>
        item &&
        item.type === "apps" &&
        (appStoreConnectAppId ? item.id === appStoreConnectAppId : true),
    );
  const includedPrv = included
    .map(asObject)
    .find(
      (item) =>
        item &&
        item.type === "preReleaseVersions" &&
        typeof prvRelData?.id === "string" &&
        item.id === prvRelData.id,
    );

  const appAttrs = (includedApp && asObject(includedApp.attributes)) ?? {};
  const prvAttrs = (includedPrv && asObject(includedPrv.attributes)) ?? {};

  const screenshotUrls: string[] = [];
  if (submissionType === "screenshot" && Array.isArray(subAttrs.screenshots)) {
    for (const entry of subAttrs.screenshots.slice(0, maximumTestFlightScreenshots)) {
      const obj = asObject(entry);
      if (obj && typeof obj.url === "string" && obj.url.trim()) {
        screenshotUrls.push(obj.url.trim());
      }
    }
  }

  return {
    status: "ok",
    submission: {
      ownership: {
        appStoreConnectAppId:
          appStoreConnectAppId ?? (typeof includedApp?.id === "string" ? includedApp.id : null),
        appBundleId: cleanString(appAttrs.bundleId, 255) ?? null,
        submissionBuildBundleId: cleanString(subAttrs.buildBundleId, 255) ?? null,
      },
      comment: cleanString(subAttrs.comment, 16_000),
      testerEmail: cleanString(subAttrs.email, 320),
      createdDate: cleanString(subAttrs.createdDate, 64),
      appVersion: cleanString(prvAttrs.version, 64),
      buildVersion: cleanString(buildAttrs.version, 64),
      osVersion: cleanString(subAttrs.osVersion, 64),
      deviceModel: cleanString(subAttrs.deviceModel, 64),
      screenshotUrls,
    },
  };
}

export async function fetchTestFlightCrashLog(
  credentials: AppleApiCredentials,
  submissionId: string,
  now: number,
): Promise<FetchCrashLogResult> {
  const body = await appleFetchJson(
    credentials,
    submissionPath("crash", submissionId, "/crashLog"),
    now,
    "apple_crashlog",
  );
  if (body.status === "not_found") return { status: "absent" };
  if (body.status === "error") return body;
  const root = asObject(body.value);
  if (!root) return { status: "error", code: "apple_crashlog_invalid_payload" };
  if (root.data === null) return { status: "absent" };
  const data = asObject(root.data);
  const attrs = data && asObject(data.attributes);
  if (!attrs) return { status: "error", code: "apple_crashlog_invalid_payload" };
  const logText = typeof attrs.logText === "string" ? attrs.logText : "";
  if (!logText.trim()) return { status: "absent" };
  return { status: "found", logText };
}

export async function downloadTestFlightScreenshot(url: string): Promise<DownloadScreenshotResult> {
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(url);
  } catch {
    return { status: "error", code: "invalid_screenshot_url" };
  }
  // URL canonicalizes IPv4 literals (including abbreviated forms) and brackets IPv6.
  const hostname = parsedUrl.hostname.replace(/\.$/u, "");
  if (
    parsedUrl.protocol !== "https:" ||
    parsedUrl.username ||
    parsedUrl.password ||
    !/^[^.]+(?:\.[^.]+)+$/u.test(hostname) ||
    hostname.startsWith("[") ||
    /^[0-9.]+$/u.test(hostname) ||
    /(?:^|\.)(?:localhost|local|internal|home\.arpa)$/u.test(hostname)
  ) {
    return { status: "error", code: "invalid_screenshot_url" };
  }
  // Observe other CDN hosts until a real screenshot confirms the Apple suffixes.
  const apiBase = parseApiBaseUrl(process.env.APP_STORE_CONNECT_API_BASE_URL);
  if (
    !/\.(?:apple|mzstatic|icloud|cdn-apple)\.com$/u.test(hostname) &&
    (!apiBase || hostname !== new URL(apiBase).hostname)
  ) {
    console.warn(hostname);
  }
  let data;
  try {
    const response = await fetch(parsedUrl.href, {
      method: "GET",
      redirect: "error",
      signal: AbortSignal.timeout(60_000),
    });
    if (!response.ok) {
      await response.body?.cancel();
      return { status: "error", code: `screenshot_http_${response.status}` };
    }
    data = await readBoundedBody(response, maxScreenshotBytes);
  } catch {
    return { status: "error", code: "screenshot_network_error" };
  }
  if (!data || data.byteLength === 0) {
    return { status: "error", code: "screenshot_invalid_size" };
  }
  const contentType = detectAttachmentType(data);
  if (!contentType) {
    return { status: "error", code: "screenshot_unsupported_type" };
  }
  return {
    status: "ok",
    contentType,
    bytes: data.byteLength,
    sha256: await sha256Hex(data),
    data,
  };
}

export async function deleteTestFlightSubmission(
  credentials: AppleApiCredentials,
  submissionType: TestFlightSubmissionType,
  submissionId: string,
  now: number,
): Promise<DeleteSubmissionResult> {
  const response = await appleFetch(
    credentials,
    submissionPath(submissionType, submissionId),
    "delete",
    now,
  );
  if (!response) return { status: "error", code: "apple_delete_network_error" };
  if (response.status === 204 || response.status === 200) return { status: "deleted" };
  if (response.status === 404) return { status: "not_found" };
  return { status: "error", code: `apple_delete_http_${response.status}` };
}

export async function confirmTestFlightSubmissionAbsent(
  credentials: AppleApiCredentials,
  submissionType: TestFlightSubmissionType,
  submissionId: string,
  now: number,
): Promise<ConfirmAbsenceResult> {
  const response = await appleFetch(
    credentials,
    submissionPath(submissionType, submissionId),
    "confirm",
    now,
  );
  if (!response) return { status: "error", code: "apple_confirm_network_error" };
  if (response.status === 404 || response.status === 410) return { status: "absent" };
  if (response.ok) return { status: "present" };
  return { status: "error", code: `apple_confirm_http_${response.status}` };
}
