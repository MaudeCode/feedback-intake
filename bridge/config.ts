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

// Only errors built from field names are safe to print.
class ConfigError extends Error {}

function invalid(name: string): never {
  throw new ConfigError(`invalid ${name}`);
}

function required(fields: Record<string, unknown>, name: string, prefix = ""): string {
  const raw = fields[name];
  const value = typeof raw === "string" ? raw.trim() : "";
  if (value) return value;
  if (prefix) invalid(prefix + name);
  throw new ConfigError(`missing ${name}`);
}

function readBaseUrl(fields: Record<string, unknown>, name: string, prefix = ""): string {
  const url = URL.parse(required(fields, name, prefix));
  if (
    !url ||
    !["http:", "https:"].includes(url.protocol) ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  )
    invalid(prefix + name);
  return url.href.replace(/\/+$/, "");
}

function readIdentifier(fields: Record<string, unknown>, name: string, prefix = ""): string {
  const value = required(fields, name, prefix);
  if (!identifierPattern.test(value)) invalid(prefix + name);
  return value;
}

function parseSource(raw: unknown, index: number): SourceConfig {
  const path = `BRIDGE_SOURCES[${index}]`;
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) invalid(path);
  const entry = raw as Record<string, unknown>;
  const prefix = path + ".";
  return {
    name: readIdentifier(entry, "name", prefix),
    relayUrl: readBaseUrl(entry, "relayUrl", prefix),
    relaySyncUrl:
      entry.relaySyncUrl === undefined ? undefined : readBaseUrl(entry, "relaySyncUrl", prefix),
    appId: entry.appId === undefined ? undefined : readIdentifier(entry, "appId", prefix),
    operatorToken: required(entry, "operatorToken", prefix),
    kanvilProjectId: required(entry, "kanvilProjectId", prefix),
    kanvilIntakeKey: required(entry, "kanvilIntakeKey", prefix),
  };
}

function parseConfig(env: NodeJS.ProcessEnv): Config {
  const kanvilUrl = readBaseUrl(env, "KANVIL_URL");
  const sanitizerUrl = readBaseUrl(env, "SANITIZER_URL");
  const sanitizerToken = required(env, "SANITIZER_TOKEN");

  let healthPort: number | undefined;
  const port = env.HEALTH_PORT?.trim();
  if (port) {
    if (!/^[1-9][0-9]{0,4}$/.test(port) || Number(port) > 65_535) invalid("HEALTH_PORT");
    healthPort = Number(port);
  }

  const rawSources = env.BRIDGE_SOURCES?.trim();
  const sourcesFile = env.BRIDGE_SOURCES_FILE?.trim();
  if (rawSources && sourcesFile) invalid("BRIDGE_SOURCES");

  if (rawSources || sourcesFile) {
    let jsonText = rawSources;
    if (sourcesFile) {
      try {
        jsonText = readFileSync(sourcesFile, "utf8");
      } catch {
        invalid("BRIDGE_SOURCES_FILE");
      }
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(jsonText ?? "");
    } catch {
      invalid(sourcesFile ? "BRIDGE_SOURCES_FILE" : "BRIDGE_SOURCES");
    }
    if (!Array.isArray(parsed) || parsed.length === 0) invalid("BRIDGE_SOURCES");
    const sources: SourceConfig[] = [];
    const seenNames = new Set<string>();
    for (const [index, item] of parsed.entries()) {
      const source = parseSource(item, index);
      if (seenNames.has(source.name)) invalid(`BRIDGE_SOURCES[${index}].name`);
      seenNames.add(source.name);
      sources.push(source);
    }
    const deliveryzToken =
      healthPort === undefined
        ? env.DELIVERYZ_TOKEN?.trim() || undefined
        : required(env, "DELIVERYZ_TOKEN");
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
  const relayUrl = readBaseUrl(env, "RELAY_URL");
  const operatorToken = required(env, "FEEDBACK_OPERATOR_TOKEN");
  const kanvilIntakeKey = required(env, "KANVIL_INTAKE_KEY");
  const kanvilProjectId = required(env, "KANVIL_PROJECT_ID");
  const relaySyncUrl = env.RELAY_SYNC_URL?.trim() ? readBaseUrl(env, "RELAY_SYNC_URL") : undefined;
  const appId = env.FEEDBACK_APP_ID?.trim() ? readIdentifier(env, "FEEDBACK_APP_ID") : undefined;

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

// Exit code 2 for a missing or invalid variable, naming only the variable.
export function readConfig(env: NodeJS.ProcessEnv = process.env): Config | number {
  try {
    return parseConfig(env);
  } catch (error) {
    if (!(error instanceof ConfigError)) throw error;
    console.error(`Feedback bridge: ${error.message}`);
    return 2;
  }
}
