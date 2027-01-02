import { createHash, randomBytes } from "node:crypto";
import { once } from "node:events";
import { readdir } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import { dirname } from "node:path";
import sharp from "sharp";
import { expect, it, vi } from "vitest";

import { maxOutputBytes } from "../attachments.ts";
import { createSanitizerServer, forbidden, maxInputBytes } from "../sanitizer.ts";
import { listen } from "./httpServer.ts";
import {
  sanitizerToken,
  spawnSanitizer,
  startSanitizer,
  useSanitizer,
} from "./sanitizerProcess.ts";

const sanitizer = useSanitizer();

async function sanitize(data: Buffer, type: string, token = sanitizerToken) {
  const response = await fetch(`${sanitizer.url}/v1/sanitize?type=${encodeURIComponent(type)}`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}` },
    body: Uint8Array.from(data),
  });
  const body = Buffer.from(await response.arrayBuffer());
  return {
    status: response.status,
    type: response.headers.get("content-type"),
    digest: response.headers.get("x-content-sha256"),
    body,
  };
}

async function kept(data: Buffer, type: string) {
  const result = await sanitize(data, type);
  expect(result.status).toBe(200);
  expect(result.digest).toBe(createHash("sha256").update(result.body).digest("hex"));
  expect(await readdir(sanitizer.temp)).toEqual([]);
  return result;
}

async function dropped(data: Buffer, type: string) {
  const result = await sanitize(data, type);
  expect([result.status, result.type]).toEqual([200, "application/json"]);
  return (JSON.parse(result.body.toString()) as { dropped: string }).dropped;
}

const image = (width: number, height: number) =>
  sharp({ create: { width, height, channels: 3, background: "#c33" } });

async function refusedStartup(env: Record<string, string>) {
  const child = spawnSanitizer({ SANITIZER_PORT: "0", PATH: sanitizer.stubs.path, ...env });
  try {
    expect(await child.started).toEqual({ code: 2 });
    return child.output();
  } finally {
    await child.stop();
  }
}

it.each([
  ...new Set([
    ...forbidden,
    "PUBLISHER_CONFIG",
    "TESTFLIGHT_WEBHOOK_SECRET_XENON",
    "FEEDBACK_PUBLISHER_KEY",
    "WAKE_SECRET",
    "FEEDBACK_OPERATOR_TOKEN_SHA256",
    "CONVEX_DEPLOY_KEY",
  ]),
])("refuses to start with %s, naming it without its value", async (name) => {
  const output = await refusedStartup({
    SANITIZER_TOKEN: sanitizerToken,
    [name]: "synthetic-forbidden-value",
  });
  expect(output).toContain(name);
  expect(output).not.toContain("synthetic-forbidden-value");
});

it("refuses to start without SANITIZER_TOKEN", async () => {
  expect(await refusedStartup({})).toContain("missing SANITIZER_TOKEN");
});

it("answers only an authorized sanitize request within its type's byte limit", async () => {
  const png = await image(20, 20).png().toBuffer();
  expect((await sanitize(png, "image/png", "wrong-token")).status).toBe(401);
  expect(
    (
      await fetch(`${sanitizer.url}/v1/sanitize?type=image%2Fpng`, {
        method: "POST",
        body: Uint8Array.from(png),
      })
    ).status,
  ).toBe(401);
  expect(
    (
      await fetch(`${sanitizer.url}/v1/other`, {
        method: "POST",
        headers: { authorization: `Bearer ${sanitizerToken}` },
      })
    ).status,
  ).toBe(404);
  const health = await fetch(`${sanitizer.url}/healthz`);
  expect([health.status, await health.text()]).toEqual([200, "ok"]);
  const oversized = await new Promise<number | undefined>((resolve, reject) => {
    const request = httpRequest(
      `${sanitizer.url}/v1/sanitize?type=image%2Fpng`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${sanitizerToken}`,
          "content-length": maxInputBytes["image/png"]! + 1,
        },
      },
      (response) => {
        response.resume();
        request.destroy();
        resolve(response.statusCode);
      },
    );
    request.on("error", reject);
    request.flushHeaders();
  });
  expect(oversized).toBe(413);
  expect((await kept(png, "image/png")).type).toBe("image/png");
});

it("re-encodes images without EXIF, GPS, or XMP and fits them inside 2560x2560", async () => {
  const jpeg = await image(64, 48)
    .withExif({
      IFD0: { Copyright: "synthetic" },
      IFD3: { GPSLatitudeRef: "N", GPSLatitude: "51/1 30/1 0/1" },
    })
    .withXmp(
      '<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">' +
        '<rdf:Description xmlns:dc="http://purl.org/dc/elements/1.1/" dc:creator="synthetic-creator"/></rdf:RDF></x:xmpmeta>',
    )
    .jpeg()
    .toBuffer();
  const cleaned = await kept(jpeg, "image/jpeg");
  expect(cleaned.type).toBe("image/jpeg");
  const metadata = await sharp(cleaned.body).metadata();
  expect(metadata).toMatchObject({ format: "jpeg", width: 64, height: 48 });
  expect(metadata.exif).toBeUndefined();
  expect(metadata.xmp).toBeUndefined();
  expect(cleaned.body.includes("synthetic-creator")).toBe(false);
  expect(
    await sharp(
      (await kept(await image(3000, 1000).png().toBuffer(), "image/png")).body,
    ).metadata(),
  ).toMatchObject({
    format: "png",
    width: 2560,
    height: 853,
  });
});

it.each(["png", "jpeg"] as const)("keeps a whole-page %s at its full size", async (format) => {
  const page = await image(390, 8000).toFormat(format).toBuffer();
  const result = await kept(page, `image/${format}`);
  expect(await sharp(result.body).metadata()).toMatchObject({ format, width: 390, height: 8000 });
});

it("bounds a rotated whole-page capture to 16,777,216 upright pixels", async () => {
  const page = await image(12_000, 3000).withMetadata({ orientation: 6 }).jpeg().toBuffer();
  const result = await kept(page, "image/jpeg");
  expect(await sharp(result.body).metadata()).toMatchObject({ width: 2048, height: 8192 });
});

// Each input fits maxInputBytes, but re-encoding it at full size does not fit maxOutputBytes.
const noise = (height: number, channels: 1 | 3) =>
  sharp(randomBytes(512 * height * channels), { raw: { width: 512, height, channels } });

it.each([
  ["png", "as a full-size JPEG", noise(12_000, 1).toColourspace("b-w").png(), 12_000],
  ["jpeg", "at a reduced size", noise(32_768, 3).jpeg({ quality: 70 }), 24_576],
] as const)("keeps a noisy whole-page %s %s", async (format, _, page, height) => {
  const result = await kept(await page.toBuffer(), `image/${format}`);
  expect(result.type).toBe("image/jpeg");
  expect(result.body.length).toBeLessThanOrEqual(maxOutputBytes);
  expect(await sharp(result.body).metadata()).toMatchObject({ format: "jpeg", height });
});

it("drops unsafe or unusable attachments with a fixed reason", async () => {
  expect(await dropped(await image(10001, 10000).png().toBuffer(), "image/png")).toBe("too large");
  expect(
    await dropped(
      Buffer.concat([Buffer.from("89504e470d0a1a0a", "hex"), Buffer.from("<html>")]),
      "image/png",
    ),
  ).toBe("failed validation");
  expect(await dropped(Buffer.from("LONG synthetic clip"), "video/mp4")).toBe("too long");
  expect(await dropped(Buffer.from("not an image at all"), "toString")).toBe("failed validation");
  expect(await readdir(sanitizer.temp)).toEqual([]);
});

it.each([
  ["HUGE", "too large"],
  ["ZERO", "failed validation"],
  ["MISSING", "failed validation"],
])("rejects %s video dimensions before transcoding", async (prefix, reason) => {
  expect(await dropped(Buffer.from(prefix), "video/mp4")).toBe(reason);
  expect(await sanitizer.stubs.calls()).toEqual([]);
});

it("rejects a negative HEIC grid index before decoding", async () => {
  const heic = Buffer.concat([Buffer.from("NEGATIVE"), await image(40, 30).png().toBuffer()]);
  expect(await dropped(heic, "image/heic")).toBe("failed validation");
  expect(await sanitizer.stubs.calls()).toEqual([]);
});

it("rejects SVG and mismatched raster formats", async () => {
  const svg = Buffer.from(
    '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>',
  );
  const png = await image(20, 20).png().toBuffer();
  for (const [bytes, type] of [
    [svg, "image/png"],
    [png, "image/jpeg"],
    [png, "image/webp"],
  ] as const) {
    expect(await dropped(bytes, type)).toBe("failed validation");
  }
  expect((await kept(png, "image/png")).type).toBe("image/png");
});

async function expectMediaEnvironment(args: string[]) {
  const directory = dirname(args.at(-1)!);
  expect(dirname(directory)).toBe(sanitizer.temp);
  expect(await sanitizer.stubs.environments()).toEqual([
    { tool: "ffprobe", PATH: sanitizer.stubs.path, TMPDIR: sanitizer.temp },
    { tool: "ffmpeg", PATH: sanitizer.stubs.path, TMPDIR: directory },
  ]);
}

it("transcodes video with file-only access, bounded duration and isolated processes", async () => {
  const video = await kept(Buffer.from("synthetic clip"), "video/quicktime");
  expect(video.type).toBe("video/mp4");
  const ffmpeg = JSON.parse(video.body.toString()) as string[];
  expect(ffmpeg.slice(0, 7)).toEqual([
    "-nostdin",
    "-v",
    "error",
    "-protocol_whitelist",
    "file",
    "-f",
    "mov",
  ]);

  const duration = ffmpeg.indexOf("-t");
  expect(duration).toBeGreaterThan(ffmpeg.indexOf("-i"));
  expect(ffmpeg[duration + 1]).toBe("121");
  const size = ffmpeg.indexOf("-fs");
  expect(size).toBeGreaterThan(ffmpeg.indexOf("-i"));
  expect(ffmpeg[size + 1]).toBe("10500000");
  await expectMediaEnvironment(ffmpeg);
});

it.each([
  ["GAINHEIC", "[0:g:1]"],
  ["GRIDHEIC", "[0:g:0]"],
  ["NONEHEIC", "[0:v:0]"],
])("decodes %s using %s", async (prefix, stream) => {
  const heic = Buffer.concat([Buffer.from(prefix), await image(40, 30).png().toBuffer()]);
  const result = await kept(heic, "image/heic");
  expect(result.type).toBe("image/jpeg");
  expect(await sharp(result.body).metadata()).toMatchObject({
    format: "jpeg",
    width: 40,
    height: 30,
  });
  const [args] = await sanitizer.stubs.calls();
  await expectMediaEnvironment(args);
  const compression = args.indexOf("-compression_level");
  expect(compression).toBeGreaterThan(args.indexOf("-i"));
  expect(args[compression + 1]).toBe("0");
  expect(args[args.indexOf("-filter_complex") + 1]).toBe(
    stream + "scale=2560:2560:force_original_aspect_ratio=decrease[out]",
  );
});

it("rejects oversized HEIC before decoding", async () => {
  expect(await dropped(Buffer.from("HUGE synthetic heic"), "image/heic")).toBe("too large");
  expect(await sanitizer.stubs.calls()).toEqual([]);
});

it("removes startup scratch space after an invalid SANITIZER_PORT exits with code 2", async () => {
  vi.stubEnv("TMPDIR", sanitizer.stubs.path);
  try {
    const files = await readdir(sanitizer.stubs.path);
    await expect(startSanitizer(sanitizer.stubs.path, "65536")).rejects.toThrow(
      "exited 2: Feedback sanitizer: invalid SANITIZER_PORT",
    );
    expect(await readdir(sanitizer.stubs.path)).toEqual(files);
  } finally {
    vi.unstubAllEnvs();
  }
});

it("converts WebP into a bounded JPEG", async () => {
  const result = await kept(await image(48, 32).webp().toBuffer(), "image/webp");
  expect(result.type).toBe("image/jpeg");
  expect(await sharp(result.body).metadata()).toMatchObject({
    format: "jpeg",
    width: 48,
    height: 32,
  });
});

async function pngEndpoint() {
  const http = createSanitizerServer(sanitizerToken);
  const url = (await listen(http)) + "/v1/sanitize?type=image%2Fpng";
  const png = await image(20, 20).png().toBuffer();
  const headers = { authorization: "Bearer " + sanitizerToken };
  const post = async (data = png) => {
    const response = await fetch(url, { method: "POST", headers, body: Uint8Array.from(data) });
    await response.arrayBuffer();
    return response.status;
  };
  return { http, url, png, headers, post };
}

it("refuses concurrent uploads while an admitted body is still arriving", async () => {
  const { http, url, png, headers, post } = await pngEndpoint();
  const admitted = once(http, "request");
  const first = httpRequest(url, {
    method: "POST",
    headers: { ...headers, "content-length": png.length },
  });
  const done = once(first, "response");
  try {
    first.flushHeaders();
    await admitted;
    const busy = await post();
    first.end(png);
    const [response] = await done;
    response.resume();
    expect([busy, response.statusCode, await post()]).toEqual([503, 200, 200]);
  } finally {
    first.destroy();
  }
});

it("rejects a truncated stream and releases the busy lock", async () => {
  const { http, png, post } = await pngEndpoint();
  // Node aborts a short socket read before normal EOF. Give the handler a complete
  // stream with a larger declared length to exercise its own length check.
  http.prependOnceListener("request", (request) => {
    request.headers["content-length"] = String(png.length + 1);
  });
  expect(await post()).toBe(400);
  expect(await post()).toBe(200);
});

it("limits sanitizer headers and request duration", async () => {
  const { http, url, post } = await pngEndpoint();
  expect((await fetch(url, { headers: { "x-padding": "x".repeat(8192) } })).status).toBe(431);
  expect(http.requestTimeout).toBe(60_000);
  expect(await post()).toBe(200);
});

it("caps streamed bytes independently of the declared size and releases the slot", async () => {
  const { http, post } = await pngEndpoint();
  // Override the parsed header as in the short-stream case above.
  http.prependOnceListener("request", (request) => {
    request.headers["content-length"] = "1";
  });
  expect(await post(Buffer.alloc(maxInputBytes["image/png"]! + 1))).toBe(413);
  expect(await post()).toBe(200);
});
