import { createHash } from "node:crypto";
import { readdir } from "node:fs/promises";
import { request as httpRequest } from "node:http";
import sharp from "sharp";
import { afterAll, beforeAll, beforeEach, expect, it } from "vitest";

import { forbidden, maxInputBytes } from "../sanitizer.ts";
import { mediaStubs, sanitizerToken, spawnSanitizer, startSanitizer } from "./sanitizerProcess.ts";

let stubs: Awaited<ReturnType<typeof mediaStubs>>;
let sanitizer: Awaited<ReturnType<typeof startSanitizer>>;

beforeAll(async () => {
  stubs = await mediaStubs();
  sanitizer = await startSanitizer(stubs.path);
});
afterAll(async () => {
  await sanitizer?.stop();
  await stubs?.remove();
});
beforeEach(async () => {
  await stubs.reset();
});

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

it.each([...forbidden, "TESTFLIGHT_WEBHOOK_SECRET_XENON"])(
  "refuses to start with %s, naming it without its value",
  async (name) => {
    const child = spawnSanitizer({
      SANITIZER_TOKEN: sanitizerToken,
      SANITIZER_PORT: "0",
      PATH: stubs.path,
      [name]: "synthetic-forbidden-value",
    });
    const started = await child.started;
    await child.stop();
    expect(started).toEqual({ code: 2 });
    expect(child.output()).toContain(name);
    expect(child.output()).not.toContain("synthetic-forbidden-value");
  },
);

it("refuses to start without SANITIZER_TOKEN", async () => {
  const child = spawnSanitizer({ SANITIZER_PORT: "0", PATH: stubs.path });
  const started = await child.started;
  await child.stop();
  expect(started).toEqual({ code: 2 });
  expect(child.output()).toContain("missing SANITIZER_TOKEN");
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

it("decodes HEIC photos and transcodes video with isolated file-only ffmpeg arguments", async () => {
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

  const heic = Buffer.concat([Buffer.from("GAINHEIC"), await image(40, 30).png().toBuffer()]);
  const result = await kept(heic, "image/heic");
  expect(result.type).toBe("image/jpeg");
  expect(await sharp(result.body).metadata()).toMatchObject({
    format: "jpeg",
    width: 40,
    height: 30,
  });
  expect(await dropped(Buffer.from("HUGE synthetic heic"), "image/heic")).toBe("too large");
});
