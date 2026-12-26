import { base64ToBytes, bytesToBase64Url, sha256Hex } from "./crypto";
import { readBoundedBody, readBoundedJson } from "./streams";
import { asObject, attachmentLimits, detectAttachmentType } from "./feedback";
import { maximumTestFlightScreenshots, type TestFlightSubmissionType } from "./testflight";

const defaultAppleApiBase = "https://api.appstoreconnect.apple.com";
const maxApiResponseBytes = 4 * 1024 * 1024;
const maxScreenshotBytes = Math.max(...Object.values(attachmentLimits.types));

export type AppleApiCredentials = {
  issuerId: string;
  keyId: string;
  privateKeyDer: Uint8Array<ArrayBuffer>;
  apiBaseUrl: string;
};

export type FetchedTestFlightSubmission = {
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

export type FetchSubmissionResult =
  | { status: "ok"; submission: FetchedTestFlightSubmission }
  | { status: "not_found" }
  | { status: "error"; code: string };

export type FetchCrashLogResult =
  | { status: "found"; logText: string }
  | { status: "absent" }
  | { status: "error"; code: string };

export type DownloadScreenshotResult =
  | {
      status: "ok";
      contentType: "image/png" | "image/jpeg" | "image/heic";
      bytes: number;
      sha256: string;
      data: Uint8Array<ArrayBuffer>;
    }
  | { status: "error"; code: string };

export type DeleteSubmissionResult =
  | { status: "deleted" }
  | { status: "not_found" }
  | { status: "error"; code: string };

export type ConfirmAbsenceResult =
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

export async function createAppleJwt(
  credentials: AppleApiCredentials,
  now: number,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "pkcs8",
    credentials.privateKeyDer,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const encoder = new TextEncoder();
  const iat = Math.floor(now / 1_000);
  const header = bytesToBase64Url(
    encoder.encode(JSON.stringify({ alg: "ES256", kid: credentials.keyId, typ: "JWT" })),
  );
  const payload = bytesToBase64Url(
    encoder.encode(
      JSON.stringify({
        iss: credentials.issuerId,
        iat,
        exp: iat + 10 * 60,
        aud: "appstoreconnect-v1",
      }),
    ),
  );
  const signingInput = `${header}.${payload}`;
  const signature = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, encoder.encode(signingInput)),
  );
  return `${signingInput}.${bytesToBase64Url(signature)}`;
}

function resourcePath(submissionType: TestFlightSubmissionType): string {
  return submissionType === "screenshot"
    ? "betaFeedbackScreenshotSubmissions"
    : "betaFeedbackCrashSubmissions";
}

function cleanString(value: unknown, maxLength: number): string | undefined {
  if (typeof value !== "string") return undefined;
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  return Array.from(trimmed).slice(0, maxLength).join("");
}

async function appleFetch(
  credentials: AppleApiCredentials,
  path: string,
  method: "GET" | "DELETE",
  now: number,
): Promise<Response | null> {
  const jwt = await createAppleJwt(credentials, now);
  try {
    return await fetch(`${credentials.apiBaseUrl}${path}`, {
      method,
      headers: {
        authorization: `Bearer ${jwt}`,
        accept: "application/json",
      },
      redirect: "error",
    });
  } catch {
    return null;
  }
}

export async function fetchTestFlightSubmission(
  credentials: AppleApiCredentials,
  submissionType: TestFlightSubmissionType,
  submissionId: string,
  now: number,
): Promise<FetchSubmissionResult> {
  const encodedId = encodeURIComponent(submissionId);
  const subResponse = await appleFetch(
    credentials,
    `/v1/${resourcePath(submissionType)}/${encodedId}?include=build`,
    "GET",
    now,
  );
  if (!subResponse) return { status: "error", code: "apple_network_error" };
  if (subResponse.status === 404) {
    await subResponse.body?.cancel();
    return { status: "not_found" };
  }
  if (!subResponse.ok) {
    const code = `apple_http_${subResponse.status}`;
    await subResponse.body?.cancel();
    return { status: "error", code };
  }
  const subBody = await readBoundedJson(subResponse, maxApiResponseBytes);
  if (!subBody.ok)
    return {
      status: "error",
      code: subBody.reason === "too_large" ? "apple_response_too_large" : "apple_invalid_json",
    };
  const subRoot = asObject(subBody.value);
  const subData = subRoot && asObject(subRoot.data);
  const subAttrs = (subData && asObject(subData.attributes)) ?? {};
  const subRels = (subData && asObject(subData.relationships)) ?? {};
  const buildRel = asObject(subRels.build);
  const buildRelData = buildRel && asObject(buildRel.data);
  const buildId = typeof buildRelData?.id === "string" ? buildRelData.id.trim() : "";
  if (!subData || !buildId) {
    return {
      status: "ok",
      submission: {
        ownership: {
          appStoreConnectAppId: null,
          appBundleId: null,
          submissionBuildBundleId: cleanString(subAttrs.buildBundleId, 255) ?? null,
        },
        screenshotUrls: [],
      },
    };
  }

  // Independently resolve the build -> app and preReleaseVersion from App Store Connect.
  const buildResponse = await appleFetch(
    credentials,
    `/v1/builds/${encodeURIComponent(buildId)}?include=app,preReleaseVersion`,
    "GET",
    now,
  );
  if (!buildResponse) return { status: "error", code: "apple_build_network_error" };
  if (buildResponse.status === 404) {
    await buildResponse.body?.cancel();
    return { status: "error", code: "apple_build_not_found" };
  }
  if (!buildResponse.ok) {
    const code = `apple_build_http_${buildResponse.status}`;
    await buildResponse.body?.cancel();
    return { status: "error", code };
  }
  const buildBody = await readBoundedJson(buildResponse, maxApiResponseBytes);
  if (!buildBody.ok)
    return {
      status: "error",
      code: buildBody.reason === "too_large" ? "apple_build_too_large" : "apple_build_invalid_json",
    };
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
  const response = await appleFetch(
    credentials,
    `/v1/betaFeedbackCrashSubmissions/${encodeURIComponent(submissionId)}/crashLog`,
    "GET",
    now,
  );
  if (!response) return { status: "error", code: "apple_crashlog_network_error" };
  if (response.status === 404) {
    await response.body?.cancel();
    return { status: "absent" };
  }
  if (!response.ok) {
    const code = `apple_crashlog_http_${response.status}`;
    await response.body?.cancel();
    return { status: "error", code };
  }
  const body = await readBoundedJson(response, maxApiResponseBytes);
  if (!body.ok)
    return {
      status: "error",
      code:
        body.reason === "too_large" ? "apple_crashlog_too_large" : "apple_crashlog_invalid_json",
    };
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
  if (parsedUrl.protocol !== "https:" || parsedUrl.username || parsedUrl.password) {
    return { status: "error", code: "invalid_screenshot_url" };
  }
  let response: Response;
  try {
    response = await fetch(parsedUrl.href, { method: "GET", redirect: "error" });
  } catch {
    return { status: "error", code: "screenshot_network_error" };
  }
  if (!response.ok) {
    const code = `screenshot_http_${response.status}`;
    await response.body?.cancel();
    return { status: "error", code };
  }
  const data = await readBoundedBody(response, maxScreenshotBytes);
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
    `/v1/${resourcePath(submissionType)}/${encodeURIComponent(submissionId)}`,
    "DELETE",
    now,
  );
  if (!response) return { status: "error", code: "apple_delete_network_error" };
  await response.body?.cancel();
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
    `/v1/${resourcePath(submissionType)}/${encodeURIComponent(submissionId)}`,
    "GET",
    now,
  );
  if (!response) return { status: "error", code: "apple_confirm_network_error" };
  await response.body?.cancel();
  if (response.status === 404 || response.status === 410) return { status: "absent" };
  if (response.ok) return { status: "present" };
  return { status: "error", code: `apple_confirm_http_${response.status}` };
}
