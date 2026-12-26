import { fileURLToPath } from "node:url";
import { ConvexClient } from "convex/browser";
import { readConfig } from "./config.ts";
import { deliverSource, type SourceMonitor } from "./deliver.ts";
import { serveHealth } from "./health.ts";
import { pendingSubscription, watch } from "./watch.ts";

export { readConfig, deliverSource, watch, serveHealth };

async function main(): Promise<number> {
  const config = readConfig();
  if (typeof config === "number") return config;

  const watchSources = config.sources.filter((source) => source.relaySyncUrl);
  if (!watchSources.length) {
    let failed = false;
    for (const source of config.sources) {
      if ((await deliverSource(config, source)) !== 0) failed = true;
    }
    return failed ? 1 : 0;
  }

  // Watch mode: share one ConvexClient per unique sync URL; poll-only sources still run on the 120s timer.
  const clients = new Map<string, ConvexClient>();
  for (const source of watchSources) {
    if (!clients.has(source.relaySyncUrl!)) {
      clients.set(
        source.relaySyncUrl!,
        new ConvexClient(source.relaySyncUrl!, { logger: false, unsavedChangesWarning: false }),
      );
    }
  }
  const stop = new AbortController();
  process.once("SIGTERM", () => stop.abort());

  const subscribed = new Map<string, boolean>(watchSources.map((source) => [source.name, false]));
  const monitors: SourceMonitor[] = config.sources.map((source) => ({
    source,
    failureStage: null,
  }));
  const healthMonitor = config.deliveryzToken
    ? { multiSource: config.multiSource, token: config.deliveryzToken, sources: monitors }
    : undefined;
  const isHealthy = () =>
    [...subscribed.values()].every(Boolean) &&
    [...clients.values()].every((client) => client.connectionState().isWebSocketConnected);
  const health =
    config.healthPort === undefined
      ? undefined
      : await serveHealth(config.healthPort, isHealthy, healthMonitor);

  const watchers = config.sources.map((source, index) => {
    const monitor = monitors[index]!;
    const client = source.relaySyncUrl ? clients.get(source.relaySyncUrl) : undefined;
    return watch(
      pendingSubscription(client, source, () => subscribed.set(source.name, true)),
      () => deliverSource(config, source, monitor),
      stop.signal,
    );
  });

  // If any subscription fails, stop the rest cleanly and exit 1.
  const codes = await Promise.all(
    watchers.map((promise) =>
      promise.then((code) => {
        if (code !== 0) stop.abort();
        return code;
      }),
    ),
  );
  await new Promise((resolve) => (health ? health.close(resolve) : resolve(undefined)));
  await Promise.all([...clients.values()].map((client) => client.close()));
  return codes.some((code) => code !== 0) ? 1 : 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exitCode = await main();
