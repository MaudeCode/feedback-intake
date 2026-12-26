import { readFileSync } from "node:fs";
import { setInterval, setTimeout } from "node:timers/promises";
import { configure } from "./provider.ts";
import { createRelay, validSecret } from "./relay.ts";

function fail(): never {
  console.error("Relay unavailable. Check configuration, storage and listener.");
  process.exit(2);
}

export function readStartup(env: NodeJS.ProcessEnv) {
  const { WAKE_ENABLED, WAKE_CONFIG_FILE, WAKE_KEY_FILE, WAKE_DATABASE } = env;
  if (
    !WAKE_CONFIG_FILE ||
    !WAKE_KEY_FILE ||
    !WAKE_DATABASE?.startsWith("/") ||
    !["true", "false"].includes(WAKE_ENABLED ?? "")
  )
    throw new Error("invalid relay environment");
  const key = readFileSync(WAKE_KEY_FILE, "utf8").trim();
  if (!validSecret(key)) throw new Error("invalid storage key");
  const { apps, clients } = configure(readFileSync(WAKE_CONFIG_FILE, "utf8"));
  if (apps.some((app) => app.signalKey.toString("hex") === key))
    throw new Error("storage key reused");
  return {
    clients,
    apps,
    key: Buffer.from(key, "hex"),
    path: WAKE_DATABASE,
    maxSubscriptions:
      env.WAKE_MAX_SUBSCRIPTIONS === undefined ? undefined : Number(env.WAKE_MAX_SUBSCRIPTIONS),
    enabled: WAKE_ENABLED === "true",
  };
}

async function main() {
  const { clients, ...options } = readStartup(process.env);
  const relay = await createRelay({ ...options, now: Date.now });
  const stop = new AbortController();
  process.once("SIGTERM", () => {
    relay.retire();
    stop.abort();
  });
  relay.server.listen(8080, "0.0.0.0");
  try {
    for await (const _ of setInterval(10000, undefined, { signal: stop.signal })) {
      if (stop.signal.aborted) break;
      await relay.tick();
      // Storage failed and only a new process opens it again. Docker restarts this one.
      if (!relay.healthy()) throw new Error("relay failed");
    }
  } catch (error) {
    if (!stop.signal.aborted || !(error instanceof Error) || error.name !== "AbortError")
      throw error;
  } finally {
    // Caddy checks health every second. Let it move on first.
    await setTimeout(2000);
    // An in-flight delivery can still write to SQLite until its tick finishes.
    await relay.close();
    await Promise.all(clients.map((client) => client.close()));
  }
}
if (import.meta.main) {
  process.on("uncaughtException", fail);
  process.on("unhandledRejection", fail);
  process.umask(0o077);
  void main().catch(fail);
}
