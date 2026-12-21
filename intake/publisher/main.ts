import { open } from "node:fs/promises";
import { publish } from "./worker.ts";

async function read(file: string | undefined, limit: number) {
  if (!file) throw new Error("Missing input");
  const handle = await open(file, "r");
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.size > limit) throw new Error("Invalid input");
    return JSON.parse(await handle.readFile("utf8"));
  } finally {
    await handle.close();
  }
}

try {
  await publish(
    await read(process.env.PUBLISHER_CONFIG, 16384),
    await read(process.env.PUBLISHER_EVIDENCE, 8 * 1024 * 1024),
  );
} catch {
  console.error("Feedback reconciliation failed");
  process.exitCode = 1;
}
