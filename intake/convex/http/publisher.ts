import type { FunctionArgs } from "convex/server";

import { internal } from "../_generated/api";
import { appEnvName, configuredApps } from "../lib/apps";
import { verifySha256Token } from "../lib/crypto";
import { asObject } from "../lib/feedback";
import { readBoundedJson } from "../lib/streams";
import { bearer, json, noStoreAction, pathParts } from "./shared";

export const publish = noStoreAction(async (ctx, request) => {
  const parts = pathParts(request);
  if (parts.length !== 4) return json(404, {});
  const [, , appSlug, operation] = parts;
  const apps = configuredApps();
  if (!apps.get(appSlug)?.allowFollowing) return json(404, {});
  const publisherEnv = appEnvName("FEEDBACK_PUBLISHER", appSlug);
  // Hyphens and underscores map to the same key. Never share a publisher credential.
  for (const app of apps.values()) {
    if (
      app.allowFollowing &&
      app.appId !== appSlug &&
      appEnvName("FEEDBACK_PUBLISHER", app.appId) === publisherEnv
    )
      return json(401, {});
  }
  if (!(await verifySha256Token(bearer(request), process.env[publisherEnv]))) return json(401, {});
  if (!["scan", "commit", "signalled", "cursor"].includes(operation)) return json(404, {});
  // A full commit carries up to 256 sealed receipts and 64 padding envelopes.
  const limit = operation === "commit" ? 2.5 * 1024 * 1024 : 960 * 1024;
  const parsed = await readBoundedJson(request, limit, { allowEmpty: true });
  if (!parsed.ok) return json(parsed.reason === "too_large" ? 413 : 400, {});
  const body = asObject(parsed.value);
  if (!body) return json(400, {});
  try {
    // `{ "bucket": "01" }` scans one bucket.
    if (operation === "scan") {
      if (typeof body.bucket !== "string") return json(400, {});
      return json(200, await ctx.runQuery(internal.feed.scan, { appSlug, bucket: body.bucket }));
    }
    if (typeof body.generation !== "number") return json(400, {});
    if (operation === "signalled") {
      await ctx.runMutation(internal.feed.signalled, { appSlug, generation: body.generation });
    } else if (operation === "cursor") {
      if (body.cursor !== undefined && typeof body.cursor !== "string") return json(400, {});
      await ctx.runMutation(internal.feed.cursor, {
        appSlug,
        generation: body.generation,
        cursor: body.cursor,
      });
    } else {
      // The mutation validates the complete commit payload against its Convex schema.
      const args = { ...body, appSlug } as FunctionArgs<typeof internal.feed.commit>;
      if (!(await ctx.runMutation(internal.feed.commit, args))) return json(409, {});
    }
    return json(200, {});
  } catch {
    return json(400, {});
  }
});
