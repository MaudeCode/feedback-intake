const appIdPattern = /^[a-z0-9][a-z0-9_-]{0,63}$/;

export type AppDefinition = {
  appId: string;
  appleAppIds: string[];
};

/**
 * Parses `INTAKE_APPS_JSON`: a JSON array of `{ "appId": "xenon", "appleAppIds": ["TEAM.dev.kil.xenon"] }`.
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
    apps.set(appId, { appId, appleAppIds });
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
