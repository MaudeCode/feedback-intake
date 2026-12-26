import { internal } from "../_generated/api";
import { httpAction } from "../_generated/server";
import { resolveApp } from "../lib/apps";
import { bytesToBase64Url, sha256Bytes } from "../lib/crypto";
import { validBucket } from "../lib/feed";
import { json } from "./shared";

/** Public, anonymous and shared by every reader: cacheable for at most 60 seconds. */
async function feedResponse(request: Request, body: unknown) {
  if (body === null) return json(409, {});
  const text = JSON.stringify(body);
  const etag = '"' + bytesToBase64Url(await sha256Bytes(text)) + '"';
  const headers = { "cache-control": "public, max-age=60, must-revalidate", etag };
  if (request.headers.get("if-none-match") === etag)
    return new Response(null, { status: 304, headers });
  return new Response(text, { headers: { "content-type": "application/json", ...headers } });
}

export const readFeed = httpAction(async (ctx, request) => {
  const url = new URL(request.url);
  const match = /^\/v1\/apps\/([a-z0-9_-]+)\/buckets(?:\/p([^/]*))?$/u.exec(url.pathname);
  if (
    !match ||
    (match[2] !== undefined && !validBucket(match[2])) ||
    !resolveApp(match[1])?.allowFollowing
  )
    return json(404, {});
  if (
    url.href.includes("?") ||
    request.headers.has("cookie") ||
    request.headers.has("authorization")
  )
    return json(400, {});
  const appSlug = match[1];
  const prefix = match[2];
  if (prefix === undefined)
    return feedResponse(request, { depth: await ctx.runQuery(internal.feed.depth, { appSlug }) });
  return feedResponse(
    request,
    await ctx
      .runQuery(internal.feed.bucketPage, { appSlug, bucket: prefix })
      .then((envelopes) => envelopes && { bucket: prefix, envelopes }),
  );
});
