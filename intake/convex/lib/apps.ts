import { asObject } from "./feedback";

export const appIdPattern = /^[a-z0-9][a-z0-9_-]{0,63}$/u;
const ascAppIdPattern = /^[0-9]{1,32}$/;
const bundleIdPattern = /^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$/;
const envNamePattern = /^[A-Z][A-Z0-9_]{0,127}$/;

type TestFlightAppConfig = {
  enabled: boolean;
  appStoreConnectAppId: string;
  bundleId: string;
  webhookSecretEnv?: string;
  webhookSecret?: string;
};

type ResolvedTestFlightConfig = {
  appSlug: string;
  appStoreConnectAppId: string;
  bundleId: string;
  webhookSecret: string;
};

export type AppDefinition = {
  appId: string;
  appleAppIds: string[];
  allowDevelopmentAttest?: boolean;
  /** Verified iOS reports keep no installation or App Attest identifier; see `isAnonymousReport`. */
  anonymousVerifiedReports: boolean;
  allowFollowing?: boolean;
  /** Optional App Store Connect TestFlight webhook configuration for this app. */
  testflight?: TestFlightAppConfig;
};

function parseTestFlightConfig(raw: unknown): TestFlightAppConfig | undefined {
  const entry = asObject(raw);
  if (!entry) return undefined;
  const appStoreConnectAppId =
    typeof entry.appStoreConnectAppId === "string" ? entry.appStoreConnectAppId.trim() : "";
  const bundleId = typeof entry.bundleId === "string" ? entry.bundleId.trim() : "";
  if (
    !ascAppIdPattern.test(appStoreConnectAppId) ||
    !bundleIdPattern.test(bundleId) ||
    !bundleId.includes(".")
  ) {
    return undefined;
  }
  const webhookSecretEnv =
    typeof entry.webhookSecretEnv === "string" && envNamePattern.test(entry.webhookSecretEnv.trim())
      ? entry.webhookSecretEnv.trim()
      : undefined;
  const webhookSecret =
    typeof entry.webhookSecret === "string" && entry.webhookSecret.trim().length > 0
      ? entry.webhookSecret.trim()
      : undefined;
  return {
    enabled: entry.enabled === true,
    appStoreConnectAppId,
    bundleId,
    ...(webhookSecretEnv ? { webhookSecretEnv } : {}),
    ...(webhookSecret ? { webhookSecret } : {}),
  };
}

let cachedApps: { raw: string | undefined; apps: ReadonlyMap<string, AppDefinition> } | undefined;

export function configuredApps(
  raw = process.env.INTAKE_APPS_JSON,
): ReadonlyMap<string, AppDefinition> {
  if (!cachedApps || cachedApps.raw !== raw) cachedApps = { raw, apps: parseApps(raw) };
  return cachedApps.apps;
}

/**
 * Parses `INTAKE_APPS_JSON`: a JSON array of app definitions such as
 * `{ "appId": "xenon", "appleAppIds": ["TEAM.dev.kil.xenon"], "anonymousVerifiedReports": true, "testflight": { ... } }`.
 * Returns an empty map when unset or malformed so unconfigured deployments refuse requests cleanly.
 */
function parseApps(raw: string | undefined) {
  const apps = new Map<string, AppDefinition>();
  const trimmed = raw?.trim();
  if (!trimmed) return apps;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return apps;
  }
  if (!Array.isArray(parsed)) return apps;
  for (const item of parsed) {
    const entry = asObject(item);
    if (!entry) continue;
    const appId = typeof entry.appId === "string" ? entry.appId.trim() : "";
    if (!appIdPattern.test(appId) || apps.has(appId)) continue;
    const rawAppleIds = entry.appleAppIds;
    const appleAppIds = Array.isArray(rawAppleIds)
      ? rawAppleIds
          .filter((value): value is string => typeof value === "string")
          .map((value) => value.trim())
          .filter((value) => value.length > 0)
      : [];
    const testflight = parseTestFlightConfig(entry.testflight);
    apps.set(appId, {
      appId,
      appleAppIds,
      allowDevelopmentAttest: entry.allowDevelopmentAttest === true,
      allowFollowing: entry.allowFollowing === true,
      anonymousVerifiedReports: entry.anonymousVerifiedReports === true,
      ...(testflight ? { testflight } : {}),
    });
  }
  return apps;
}

export function resolveApp(
  appId: string,
  raw = process.env.INTAKE_APPS_JSON,
): AppDefinition | null {
  if (!appIdPattern.test(appId)) return null;
  return configuredApps(raw).get(appId) ?? null;
}

export function isTestFlightGloballyDisabled(
  env: Record<string, string | undefined> = process.env,
) {
  return env.TESTFLIGHT_INTAKE_DISABLED?.trim() === "1";
}

export function appEnvName(prefix: string, appId: string): string {
  return `${prefix}_${appId.toUpperCase().replace(/[^A-Z0-9]/g, "_")}`;
}

export function resolveTestFlightConfig(
  app: AppDefinition | null,
  env: Record<string, string | undefined> = process.env,
): ResolvedTestFlightConfig | null {
  if (!app?.testflight?.enabled) return null;
  const { appStoreConnectAppId, bundleId, webhookSecretEnv, webhookSecret } = app.testflight;
  const defaultEnvName = appEnvName("TESTFLIGHT_WEBHOOK_SECRET", app.appId);
  const resolvedSecret =
    (webhookSecretEnv ? env[webhookSecretEnv]?.trim() : undefined) ||
    webhookSecret ||
    env[defaultEnvName]?.trim();
  if (!resolvedSecret) return null;
  return {
    appSlug: app.appId,
    appStoreConnectAppId,
    bundleId,
    webhookSecret: resolvedSecret,
  };
}

/**
 * Whether a report belongs to the anonymous contract: an App Attest verified iOS report for an app
 * with `anonymousVerifiedReports`. Its installId is optional, never stored or exported, and the
 * report keeps no attestation key; App Attest and rate-limit state stay in their own tables.
 */
export function isAnonymousReport(
  app: AppDefinition | null,
  tier: "verified" | "unverified",
  platform: "web" | "ios",
): boolean {
  return app?.anonymousVerifiedReports === true && tier === "verified" && platform === "ios";
}
