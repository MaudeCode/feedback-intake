const appIdPattern = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export type AppDefinition = {
  appId: string;
  appleAppIds: string[];
  /** Verified iOS reports keep no installation or App Attest identifier; see `isAnonymousReport`. */
  anonymousVerifiedReports: boolean;
};

/**
 * Parses `INTAKE_APPS_JSON`: a JSON array of
 * `{ "appId": "xenon", "appleAppIds": ["TEAM.dev.kil.xenon"], "anonymousVerifiedReports": true }`.
 * Returns an empty map when unset or malformed so unconfigured deployments refuse requests cleanly.
 */
export function configuredApps(raw = process.env.INTAKE_APPS_JSON): Map<string, AppDefinition> {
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
    if (typeof item !== "object" || item === null || Array.isArray(item)) continue;
    const entry = item as Record<string, unknown>;
    const appId = typeof entry.appId === "string" ? entry.appId.trim() : "";
    if (!appIdPattern.test(appId) || apps.has(appId)) continue;
    const rawAppleIds = entry.appleAppIds;
    const appleAppIds = Array.isArray(rawAppleIds)
      ? rawAppleIds
          .filter((value): value is string => typeof value === "string")
          .map((value) => value.trim())
          .filter((value) => value.length > 0)
      : [];
    apps.set(appId, {
      appId,
      appleAppIds,
      anonymousVerifiedReports: entry.anonymousVerifiedReports === true,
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
