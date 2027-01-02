import { internal } from "../_generated/api";
import { httpAction } from "../_generated/server";
import { resolveApp } from "../lib/apps";
import { feedEtag, validBucket } from "../lib/feed";
import { json } from "./shared";
import { publishTokenKeys } from "./tokens";

/** Public, anonymous and shared by every reader: cacheable for at most 60 seconds. */
function feedHeaders(etag: string) {
  return { "cache-control": "public, max-age=60, must-revalidate", etag };
}

function notModified(etag: string) {
  return new Response(null, { status: 304, headers: feedHeaders(etag) });
}

async function feedResponse(condition: string | null, body: unknown) {
  if (body === null) return json(409, {});
  const text = JSON.stringify(body);
  const etag = await feedEtag(text);
  if (condition === etag) return notModified(etag);
  return new Response(text, {
    headers: { "content-type": "application/json", ...feedHeaders(etag) },
  });
}

export const readFeed = httpAction(async (ctx, request) => {
  const url = new URL(request.url);
  const tokens = /^\/v1\/apps\/([a-z0-9_-]+)\/tokens$/u.exec(url.pathname);
  if (tokens) return publishTokenKeys(resolveApp(tokens[1]!));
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
  const condition = request.headers.get("if-none-match");
  if (prefix === undefined)
    return feedResponse(condition, { depth: await ctx.runQuery(internal.feed.depth, { appSlug }) });
  const args = { appSlug, bucket: prefix };
  if (condition) {
    const meta = await ctx.runQuery(internal.feed.bucketMeta, args);
    if (meta?.pageEtag === condition && Date.now() < meta.nextExpiryAt)
      return notModified(condition);
  }
  return feedResponse(condition, await ctx.runQuery(internal.feed.bucketPage, args));
});
