import { readFileSync } from "node:fs";
import { setInterval } from "node:timers/promises";
import { configure } from "./provider.ts";
import { createRelay } from "./relay.ts";

function fail(): never {
  console.error("Relay unavailable. Check configuration, storage and listener.");
  process.exit(2);
}
process.on("uncaughtException", fail);
process.on("unhandledRejection", fail);
process.umask(0o077);

async function main() {
  const { WAKE_ENABLED, WAKE_CONFIG_FILE, WAKE_KEY_FILE, WAKE_DATABASE } = process.env;
  if (
    !WAKE_CONFIG_FILE ||
    !WAKE_KEY_FILE ||
    !WAKE_DATABASE?.startsWith("/") ||
    !["true", "false"].includes(WAKE_ENABLED ?? "")
  )
    fail();
  const key = readFileSync(WAKE_KEY_FILE, "utf8").trim();
  if (!/^[a-f0-9]{64}$/.test(key)) fail();
  const { apps } = configure(readFileSync(WAKE_CONFIG_FILE, "utf8"));
  if (apps.some((app) => app.signalKey.toString("hex") === key)) fail();
  const relay = createRelay({
    apps,
    key: Buffer.from(key, "hex"),
    path: WAKE_DATABASE,
    enabled: WAKE_ENABLED === "true",
    now: Date.now,
  });
  relay.server.listen(8080, "0.0.0.0");
  for await (const _ of setInterval(10000)) await relay.tick();
}
void main().catch(fail);
