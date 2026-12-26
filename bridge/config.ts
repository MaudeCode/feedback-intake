import { readFileSync } from "node:fs";

export type SourceConfig = {
  name: string;
  relayUrl: string;
  relaySyncUrl?: string;
  appId?: string;
  operatorToken: string;
  kanvilProjectId: string;
  kanvilIntakeKey: string;
};

export type Config = {
  multiSource: boolean;
  kanvilUrl: string;
  sanitizerUrl: string;
  sanitizerToken: string;
  healthPort?: number;
  deliveryzToken?: string;
  sources: SourceConfig[];
};

const identifierPattern = /^[a-z0-9][a-z0-9_-]{0,63}$/;

function parseBaseUrl(value: string): string | null {
  try {
    const url = new URL(value);
    if (
      !["http:", "https:"].includes(url.protocol) ||
      url.username ||
      url.password ||
      url.search ||
      url.hash
    ) {
      return null;
    }
    return url.href.replace(/\/+$/, "");
  } catch {
    return null;
  }
}

function parseSource(raw: unknown, index: number): SourceConfig | string {
  const prefix = `BRIDGE_SOURCES[${index}]`;
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return prefix;
  const entry = raw as Record<string, unknown>;
  const str = (key: string) => (typeof entry[key] === "string" ? entry[key].trim() : "");
  const name = str("name");
  if (!identifierPattern.test(name)) return `${prefix}.name`;
  const relayUrl = parseBaseUrl(str("relayUrl"));
  if (!relayUrl) return `${prefix}.relayUrl`;
  let relaySyncUrl: string | undefined;
  if (entry.relaySyncUrl !== undefined) {
    const parsed =
      typeof entry.relaySyncUrl === "string" ? parseBaseUrl(entry.relaySyncUrl.trim()) : null;
    if (!parsed) return `${prefix}.relaySyncUrl`;
    relaySyncUrl = parsed;
  }
  let appId: string | undefined;
  if (entry.appId !== undefined) {
    const candidate = typeof entry.appId === "string" ? entry.appId.trim() : "";
    if (!identifierPattern.test(candidate)) return `${prefix}.appId`;
    appId = candidate;
  }
  const operatorToken = str("operatorToken");
  if (!operatorToken) return `${prefix}.operatorToken`;
  const kanvilProjectId = str("kanvilProjectId");
  if (!kanvilProjectId) return `${prefix}.kanvilProjectId`;
  const kanvilIntakeKey = str("kanvilIntakeKey");
  if (!kanvilIntakeKey) return `${prefix}.kanvilIntakeKey`;
  return { name, relayUrl, relaySyncUrl, appId, operatorToken, kanvilProjectId, kanvilIntakeKey };
}

// Exit code 2 for a missing or invalid variable, naming only the variable.
export function readConfig(env: NodeJS.ProcessEnv = process.env): Config | number {
  const missing = (name: string) => {
    console.error(`Feedback bridge: missing ${name}`);
    return 2;
  };
  const invalid = (name: string) => {
    console.error(`Feedback bridge: invalid ${name}`);
    return 2;
  };

  const rawKanvilUrl = env.KANVIL_URL?.trim();
  if (!rawKanvilUrl) return missing("KANVIL_URL");
  const kanvilUrl = parseBaseUrl(rawKanvilUrl);
  if (!kanvilUrl) return invalid("KANVIL_URL");

  const rawSanitizerUrl = env.SANITIZER_URL?.trim();
  if (!rawSanitizerUrl) return missing("SANITIZER_URL");
  const sanitizerUrl = parseBaseUrl(rawSanitizerUrl);
  if (!sanitizerUrl) return invalid("SANITIZER_URL");

  const sanitizerToken = env.SANITIZER_TOKEN?.trim();
  if (!sanitizerToken) return missing("SANITIZER_TOKEN");

  let healthPort: number | undefined;
  const port = env.HEALTH_PORT?.trim();
  if (port) {
    if (!/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65_535) return invalid("HEALTH_PORT");
    healthPort = Number(port);
  }

  const rawSources = env.BRIDGE_SOURCES?.trim();
  const sourcesFile = env.BRIDGE_SOURCES_FILE?.trim();
  if (rawSources && sourcesFile) return invalid("BRIDGE_SOURCES");

  if (rawSources || sourcesFile) {
    let jsonText = rawSources;
    if (sourcesFile) {
      try {
        jsonText = readFileSync(sourcesFile, "utf8");
      } catch {
        return invalid("BRIDGE_SOURCES_FILE");
      }
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(jsonText ?? "");
    } catch {
      return invalid(sourcesFile ? "BRIDGE_SOURCES_FILE" : "BRIDGE_SOURCES");
    }
    if (!Array.isArray(parsed) || parsed.length === 0) return invalid("BRIDGE_SOURCES");
    const sources: SourceConfig[] = [];
    const seenNames = new Set<string>();
    for (const [index, item] of parsed.entries()) {
      const source = parseSource(item, index);
      if (typeof source === "string") return invalid(source);
      if (seenNames.has(source.name)) return invalid(`BRIDGE_SOURCES[${index}].name`);
      seenNames.add(source.name);
      sources.push(source);
    }
    const deliveryzToken = env.DELIVERYZ_TOKEN?.trim() || undefined;
    if (healthPort !== undefined && !deliveryzToken) return missing("DELIVERYZ_TOKEN");
    return {
      multiSource: true,
      kanvilUrl,
      sanitizerUrl,
      sanitizerToken,
      healthPort,
      deliveryzToken,
      sources,
    };
  }

  // Legacy single-source environment variables.
  const rawRelayUrl = env.RELAY_URL?.trim();
  if (!rawRelayUrl) return missing("RELAY_URL");
  const relayUrl = parseBaseUrl(rawRelayUrl);
  if (!relayUrl) return invalid("RELAY_URL");

  const operatorToken = env.FEEDBACK_OPERATOR_TOKEN?.trim();
  if (!operatorToken) return missing("FEEDBACK_OPERATOR_TOKEN");

  const kanvilIntakeKey = env.KANVIL_INTAKE_KEY?.trim();
  if (!kanvilIntakeKey) return missing("KANVIL_INTAKE_KEY");

  const kanvilProjectId = env.KANVIL_PROJECT_ID?.trim();
  if (!kanvilProjectId) return missing("KANVIL_PROJECT_ID");

  let relaySyncUrl: string | undefined;
  const rawSyncUrl = env.RELAY_SYNC_URL?.trim();
  if (rawSyncUrl) {
    const parsed = parseBaseUrl(rawSyncUrl);
    if (!parsed) return invalid("RELAY_SYNC_URL");
    relaySyncUrl = parsed;
  }

  let appId: string | undefined;
  const rawAppId = env.FEEDBACK_APP_ID?.trim();
  if (rawAppId) {
    if (!identifierPattern.test(rawAppId)) return invalid("FEEDBACK_APP_ID");
    appId = rawAppId;
  }

  return {
    multiSource: false,
    kanvilUrl,
    sanitizerUrl,
    sanitizerToken,
    healthPort,
    deliveryzToken: env.DELIVERYZ_TOKEN?.trim() || operatorToken,
    sources: [
      {
        name: "default",
        relayUrl,
        relaySyncUrl,
        appId,
        operatorToken,
        kanvilProjectId,
        kanvilIntakeKey,
      },
    ],
  };
}
