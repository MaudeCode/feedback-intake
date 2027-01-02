// The secret-free half of the feedback bridge: the only process that parses untrusted media. It runs as its own
// container from the bridge image (`node sanitizer.ts`), holds no Relay, Intake, or Kanvil credential, and answers one
// authenticated operation: POST /v1/sanitize?type=<declared content type> with the attachment's bytes.
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import sharp from "sharp";
import { type DropReason, digestHeader, maxOutputBytes, type OutputType } from "./attachments.ts";
import { bearerVerifier } from "./bearer.ts";

sharp.cache(false);

const maxVideoSeconds = 120.5;
// Covers 48-50 MP phone sensors with headroom.
const maxInputPixels = 100_000_000;
export const maxInputBytes: Record<string, number> = {
  "image/png": 10_000_000,
  "image/jpeg": 10_000_000,
  "image/heic": 10_000_000,
  "image/webp": 10_000_000,
  "video/mp4": 20_000_000,
  "video/quicktime": 20_000_000,
  "video/webm": 20_000_000,
};
const run = promisify(execFile);
const mediaOptions = (timeout: number, directory: string) => ({
  env: { PATH: process.env.PATH ?? "/usr/bin:/bin", TMPDIR: directory },
  timeout,
  killSignal: "SIGKILL" as const,
  maxBuffer: 1_000_000,
});
const probe = (args: string[]) =>
  run("ffprobe", ["-v", "error", ...args], mediaOptions(30_000, tmpdir()));

type Sanitized = { contentType: OutputType; data: Buffer };
// Its message is the DropReason.
class Dropped extends Error {}

function checkPixels(pixels: number) {
  if (!(pixels > 0)) throw new Dropped("failed validation");
  if (pixels > maxInputPixels) throw new Dropped("too large");
}

const imageFormats: Record<string, string> = {
  "image/png": "png",
  "image/jpeg": "jpeg",
  "image/webp": "webp",
  "image/heic": "png", // decodeHeic supplies a PNG to sharp.
};
// Forcing the demuxer keeps ffmpeg from treating a crafted upload as a playlist or another container.
const demuxers: Record<string, string> = {
  "video/mp4": "mov",
  "video/quicktime": "mov",
  "video/webm": "matroska",
};

const maxImageSide = 2560;
// An image more than 3 times as long as it is wide is a whole-page screenshot, unreadable once its long side is cut to
// maxImageSide. Only its area is limited, which also keeps its short side under maxImageSide.
const maxPagePixels = 16_777_216;
// libjpeg writes nothing longer.
const maxJpegSide = 65_500;

// Re-encodes an untrusted image: applies orientation, bounds its size, and drops EXIF, GPS, XMP,
// ICC and comments, which sharp never copies unless asked. A page too large to deliver becomes a JPEG, then shrinks
// until it fits, at worst to the size any other image gets.
async function sanitizeImage(input: Buffer, contentType: string): Promise<Sanitized> {
  const options = { limitInputPixels: maxInputPixels, failOn: "error" } as const;
  let width: number;
  let height: number;
  try {
    const { autoOrient, format } = await sharp(input, { limitInputPixels: false }).metadata();
    if (format !== imageFormats[contentType]) throw new Error();
    ({ width, height } = autoOrient);
  } catch {
    throw new Dropped("failed validation");
  }
  const pixels = width * height;
  checkPixels(pixels);
  const long = Math.max(width, height);
  const page = long > 3 * Math.min(width, height);
  const minScale = Math.min(1, maxImageSide / long);
  let scale = Math.min(1, Math.sqrt(maxPagePixels / pixels));
  let png = contentType === "image/png";
  for (;;) {
    const scaled = (side: number) => (page ? Math.max(1, Math.floor(side * scale)) : maxImageSide);
    let data: Buffer;
    try {
      const pipeline = sharp(input, options)
        .rotate()
        .resize(scaled(width), scaled(height), { fit: "inside", withoutEnlargement: true });
      data = await (png ? pipeline.png() : pipeline.jpeg({ quality: 85 })).toBuffer();
    } catch {
      throw new Dropped("failed validation");
    }
    if (data.length <= maxOutputBytes)
      return { contentType: png ? "image/png" : "image/jpeg", data };
    if (!page || (!png && scale <= minScale)) throw new Dropped("too large");
    if (png) {
      png = false;
      scale = Math.min(scale, maxJpegSide / long);
    } else {
      scale = Math.max(minScale, scale * 0.75);
    }
  }
}

// sharp's bundled libvips cannot decode HEVC, so ffmpeg turns a HEIC (an iPhone tile grid, with its
// irot rotation applied) into a PNG for sanitizeImage, scaled to fit 2560x2560 while decoding.
async function decodeHeic(input: string, output: string): Promise<Buffer> {
  const source = ["-protocol_whitelist", "file", "-f", "mov", "-i", input];
  type Size = { width?: number; height?: number };
  type Group = {
    index?: number;
    type?: string;
    disposition?: { default?: number };
    components?: Size[];
  };
  let pixels: number;
  let primary: string;
  try {
    const { stdout } = await probe([
      "-show_stream_groups",
      "-show_streams",
      "-of",
      "json",
      ...source,
    ]);
    const parsed = JSON.parse(stdout) as { streams?: Size[]; stream_groups?: Group[] };
    const sizes = [
      ...(parsed.streams ?? []),
      ...(parsed.stream_groups ?? []).flatMap((group) => group.components ?? []),
    ];
    pixels = Math.max(0, ...sizes.map(({ width = 0, height = 0 }) => width * height));
    const grids = (parsed.stream_groups ?? []).filter((group) => group.type === "Tile Grid");
    const grid = grids.find((group) => group.disposition?.default) ?? grids[0];
    if (grid && (grid.index === undefined || !Number.isSafeInteger(grid.index) || grid.index < 0))
      throw new Error();
    primary = grid ? `[0:g:${grid.index}]` : "[0:v:0]";
  } catch {
    throw new Dropped("failed validation");
  }
  checkPixels(pixels);
  try {
    await run(
      "ffmpeg",
      [
        "-nostdin",
        "-v",
        "error",
        ...source,
        "-filter_complex",
        `${primary}scale=2560:2560:force_original_aspect_ratio=decrease[out]`,
        "-map",
        "[out]",
        "-frames:v",
        "1",
        "-update",
        "1",
        "-map_metadata",
        "-1",
        "-pix_fmt",
        "rgb24",
        "-compression_level",
        "0",
        output,
      ],
      mediaOptions(60_000, dirname(output)),
    );
    return await readFile(output);
  } catch {
    throw new Dropped("failed validation");
  }
}

// Transcodes an untrusted clip to a silent H.264 MP4 without metadata that fits Kanvil's limit.
async function sanitizeVideo(
  input: string,
  output: string,
  contentType: string,
): Promise<Sanitized> {
  const source = ["-protocol_whitelist", "file", "-f", demuxers[contentType]!, "-i", input];
  let duration: number;
  let pixels: number;
  try {
    const { stdout } = await probe([
      "-show_entries",
      "stream=codec_type,width,height:format=duration",
      "-of",
      "json",
      ...source,
    ]);
    const parsed = JSON.parse(stdout) as {
      streams?: Array<{ codec_type?: string; width?: number; height?: number }>;
      format?: { duration?: string };
    };
    const videos = parsed.streams?.filter((stream) => stream.codec_type === "video");
    if (videos?.length !== 1) throw new Error();
    const { width = 0, height = 0 } = videos[0];
    if (!Number.isSafeInteger(width) || width <= 0 || !Number.isSafeInteger(height) || height <= 0)
      throw new Error();
    pixels = width * height;
    duration = Number(parsed.format?.duration);
  } catch {
    throw new Dropped("failed validation");
  }
  checkPixels(pixels);
  if (!(duration > 0)) throw new Dropped("failed validation");
  if (duration > maxVideoSeconds) throw new Dropped("too long");
  const rate = Math.min(2_500_000, Math.floor((9_000_000 * 8) / duration));
  try {
    await run(
      "ffmpeg",
      [
        "-nostdin",
        "-v",
        "error",
        ...source,
        "-map",
        "0:v:0",
        "-t",
        "121",
        "-fs",
        "10500000",
        "-an",
        "-sn",
        "-dn",
        "-map_metadata",
        "-1",
        "-map_chapters",
        "-1",
        "-vf",
        "scale='min(1280,trunc(iw/2)*2)':-2",
        "-pix_fmt",
        "yuv420p",
        "-c:v",
        "libx264",
        "-preset",
        "veryfast",
        "-crf",
        "28",
        "-maxrate",
        `${rate}`,
        "-bufsize",
        `${rate * 2}`,
        "-movflags",
        "+faststart",
        output,
      ],
      mediaOptions(180_000, dirname(output)),
    );
  } catch {
    throw new Dropped("failed validation");
  }
  const data = await readFile(output);
  if (data.length > maxOutputBytes) throw new Dropped("too large");
  return { contentType: "video/mp4", data };
}

async function sanitize(input: Buffer, contentType: string, directory: string): Promise<Sanitized> {
  const staged = async () => {
    const source = join(directory, "input");
    await writeFile(source, input);
    return source;
  };
  if (contentType === "image/heic") {
    return await sanitizeImage(
      await decodeHeic(await staged(), join(directory, "decoded.png")),
      contentType,
    );
  }
  if (Object.hasOwn(imageFormats, contentType)) return await sanitizeImage(input, contentType);
  if (Object.hasOwn(demuxers, contentType)) {
    return await sanitizeVideo(await staged(), join(directory, "output.mp4"), contentType);
  }
  throw new Dropped("failed validation");
}

export function createSanitizerServer(token: string): Server {
  const verifyBearer = bearerVerifier(token);
  let busy = false;
  const handle = async (request: IncomingMessage, response: ServerResponse) => {
    const url = new URL(request.url ?? "/", "http://sanitizer");
    if (request.method === "GET" && url.pathname === "/healthz") {
      return void response.writeHead(200, { "content-type": "text/plain" }).end("ok");
    }
    const refuse = (status: number) =>
      void response.writeHead(status, { connection: "close" }).end();
    if (request.method !== "POST" || url.pathname !== "/v1/sanitize") return refuse(404);
    if (!verifyBearer(request.headers.authorization)) return refuse(401);
    const contentType = url.searchParams.get("type") ?? "";
    const length = Number(request.headers["content-length"]);
    const limit = Object.hasOwn(maxInputBytes, contentType)
      ? maxInputBytes[contentType]!
      : Math.max(...Object.values(maxInputBytes));
    if (!Number.isSafeInteger(length) || length < 1 || length > limit) return refuse(413);
    if (busy) return refuse(503);
    busy = true;
    let result: Sanitized | { dropped: DropReason };
    try {
      const chunks: Buffer[] = [];
      let total = 0;
      for await (const chunk of request) {
        total += chunk.length;
        if (total > limit) return refuse(413);
        chunks.push(chunk as Buffer);
      }
      if (total !== length) return refuse(400);
      const input = Buffer.concat(chunks, total);
      const directory = await mkdtemp(join(tmpdir(), "sanitize-"));
      try {
        result = await sanitize(input, contentType, directory);
      } catch (error) {
        if (!(error instanceof Dropped)) throw error;
        result = { dropped: error.message as DropReason };
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    } finally {
      busy = false;
    }
    if ("dropped" in result) {
      return void response
        .writeHead(200, { "content-type": "application/json" })
        .end(JSON.stringify(result));
    }
    response
      .writeHead(200, {
        "content-type": result.contentType,
        "content-length": result.data.length,
        [digestHeader]: createHash("sha256").update(result.data).digest("hex"),
      })
      .end(result.data);
  };
  return createServer({ requestTimeout: 60_000, maxHeaderSize: 8_192 }, (request, response) => {
    void handle(request, response).catch(() => {
      if (!response.headersSent) response.writeHead(500, { connection: "close" }).end();
    });
  });
}

// Bridge and publisher configuration. A decoder compromise here must not reach any of it.
export const forbidden = [
  "RELAY_URL",
  "RELAY_SYNC_URL",
  "FEEDBACK_OPERATOR_TOKEN",
  "FEEDBACK_OPERATOR_TOKEN_SHA256",
  "CONVEX_DEPLOY_KEY",
  "PUBLISHER_CONFIG",
  "KANVIL_URL",
  "KANVIL_INTAKE_KEY",
  "KANVIL_PROJECT_ID",
  "BRIDGE_SOURCES",
  "BRIDGE_SOURCES_FILE",
  "DELIVERYZ_TOKEN",
  "APP_STORE_CONNECT_ISSUER_ID",
  "APP_STORE_CONNECT_KEY_ID",
  "APP_STORE_CONNECT_PRIVATE_KEY",
  "APP_STORE_CONNECT_API_BASE_URL",
  "TESTFLIGHT_WEBHOOK_SECRET",
];

const forbiddenPrefixes = [
  "APP_STORE_CONNECT_",
  "TESTFLIGHT_WEBHOOK_SECRET_",
  "FEEDBACK_PUBLISHER_",
  "WAKE_",
];

async function main(): Promise<number> {
  for (const name of Object.keys(process.env)) {
    if (forbidden.includes(name) || forbiddenPrefixes.some((prefix) => name.startsWith(prefix))) {
      console.error(`Feedback sanitizer: refusing to start with ${name}`);
      return 2;
    }
  }
  const token = process.env.SANITIZER_TOKEN?.trim();
  if (!token) {
    console.error("Feedback sanitizer: missing SANITIZER_TOKEN");
    return 2;
  }
  delete process.env.SANITIZER_TOKEN;
  const port = process.env.SANITIZER_PORT?.trim() || "8080";
  if (!/^(0|[1-9][0-9]{0,4})$/.test(port) || Number(port) > 65_535) {
    console.error("Feedback sanitizer: invalid SANITIZER_PORT");
    return 2;
  }
  const server = createSanitizerServer(token);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(Number(port), "0.0.0.0", resolve);
  });
  const address = server.address();
  console.log(
    `Feedback sanitizer: listening on port ${typeof address === "object" && address ? address.port : port}`,
  );
  await new Promise((resolve) => process.once("SIGTERM", resolve));
  await new Promise((resolve) => server.close(resolve));
  return 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) process.exitCode = await main();
