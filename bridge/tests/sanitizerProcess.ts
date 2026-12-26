import { afterAll, beforeAll, beforeEach } from "vitest";
import { spawn } from "node:child_process";
import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const sanitizer = fileURLToPath(new URL("../sanitizer.ts", import.meta.url));
export const sanitizerToken = "synthetic-sanitizer-token";

async function mediaStubs() {
  const directory = await mkdtemp(join(tmpdir(), "feedback-media-stubs-"));
  const stub = (source: string) =>
    `#!${process.execPath}\nconst fs = require("node:fs");\nconst path = require("node:path");\n` +
    // CoreFoundation adds this key after launch even with an empty child environment.
    `if (process.platform === "darwin") delete process.env.__CF_USER_TEXT_ENCODING;\n` +
    `const args = process.argv.slice(2);\nfs.appendFileSync(path.join(__dirname, "env.log"), JSON.stringify({ ...process.env, tool: path.basename(process.argv[1]) }) + "\\n");\n${source}\n`;
  await writeFile(
    join(directory, "ffprobe"),
    stub(`const input = fs.readFileSync(args.at(-1), "utf8");
const [width, height] = input.startsWith("HUGE") ? [10001, 10000] : input.startsWith("ZERO") ? [0, 64] : input.startsWith("MISSING") ? [64, undefined] : [64, 64];
const grid = (index, primary) => ({ index, type: "Tile Grid", disposition: { default: primary ? 1 : 0 }, components: [{ width, height }] });
const groups = input.startsWith("NEGATIVE") ? [grid(-1, true)] : input.startsWith("GRIDHEIC") ? [grid(0, true)] : input.startsWith("GAINHEIC") ? [grid(0, false), grid(1, true)] : [];
process.stdout.write(JSON.stringify({ streams: [{ codec_type: "video", width, height }], stream_groups: groups,
  format: { duration: input.startsWith("LONG") ? "300" : "3.2" } }));`),
  );
  await writeFile(
    join(directory, "ffmpeg"),
    stub(`fs.appendFileSync(path.join(__dirname, "calls.log"), JSON.stringify(args) + "\\n");
const output = args.at(-1);
if (output.endsWith(".png")) fs.writeFileSync(output, fs.readFileSync(args[args.indexOf("-i") + 1]).subarray(8));
else fs.writeFileSync(output, JSON.stringify(args));`),
  );
  await Promise.all(["ffprobe", "ffmpeg"].map((name) => chmod(join(directory, name), 0o755)));
  const log = (name: string) => readFile(join(directory, name), "utf8").catch(() => "");
  return {
    path: directory,
    calls: async () =>
      (await log("calls.log"))
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as string[]),
    environments: async () =>
      (await log("env.log"))
        .split("\n")
        .filter(Boolean)
        .map((line) => JSON.parse(line) as Record<string, string>),
    reset: () =>
      Promise.all(
        ["calls.log", "env.log"].map((name) => rm(join(directory, name), { force: true })),
      ),
    remove: () => rm(directory, { recursive: true, force: true }),
  };
}

export function spawnSanitizer(env: Record<string, string>) {
  const child = spawn(process.execPath, [sanitizer], { env });
  let output = "";
  const exited = new Promise<number | null>((resolve, reject) => {
    child.on("error", reject);
    child.on("close", resolve);
  });
  const started = new Promise<{ url: string } | { code: number | null }>((resolve, reject) => {
    const read = (chunk: Buffer) => {
      output += chunk;
      const port = /listening on port (\d+)/.exec(output)?.[1];
      if (port) resolve({ url: `http://127.0.0.1:${port}` });
    };
    child.stdout.on("data", read);
    child.stderr.on("data", read);
    void exited.then((code) => resolve({ code }), reject);
  });
  return {
    started,
    output: () => output,
    stop: async () => {
      child.kill("SIGTERM");
      return await exited;
    },
  };
}

export async function startSanitizer(stubs: string, port = "0") {
  const temp = await mkdtemp(join(tmpdir(), "feedback-sanitizer-tmp-"));
  let child: ReturnType<typeof spawnSanitizer> | undefined;
  const stop = async () => {
    try {
      await child?.stop();
    } finally {
      await rm(temp, { recursive: true, force: true });
    }
  };
  try {
    child = spawnSanitizer({
      SANITIZER_TOKEN: sanitizerToken,
      SANITIZER_PORT: port,
      PATH: stubs,
      TMPDIR: temp,
    });
    const started = await child.started;
    if (!("url" in started))
      throw new Error(`The sanitizer exited ${started.code}: ${child.output()}`);
    return { url: started.url, temp, output: child.output, stop };
  } catch (error) {
    await stop();
    throw error;
  }
}

// One child per suite. Reset only the media-call records between cases.
export function useSanitizer() {
  let stubs: Awaited<ReturnType<typeof mediaStubs>>;
  let child: Awaited<ReturnType<typeof startSanitizer>>;
  beforeAll(async () => {
    stubs = await mediaStubs();
    child = await startSanitizer(stubs.path);
  });
  afterAll(async () => {
    try {
      await child?.stop();
    } finally {
      await stubs?.remove();
    }
  });
  beforeEach(async () => {
    await stubs.reset();
  });
  return {
    get url() {
      return child.url;
    },
    get temp() {
      return child.temp;
    },
    get stubs() {
      return stubs;
    },
  };
}
