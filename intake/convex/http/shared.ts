import { httpAction } from "../_generated/server";
import { operatorAccess } from "../lib/feedback";
import { readBoundedJson } from "../lib/streams";

export function noStoreAction(handler: Parameters<typeof httpAction>[0]) {
  return httpAction(async (ctx, request) => {
    const response = await handler(ctx, request);
    response.headers.set("cache-control", "no-store");
    return response;
  });
}

export function json(
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

export function rateLimited(retryAfterMs: number, headers?: Record<string, string>) {
  return json(
    429,
    { error: "rate_limited" },
    {
      ...headers,
      "retry-after": String(Math.ceil(retryAfterMs / 1_000)),
    },
  );
}

export function bearer(request: Request): string | null {
  const value = request.headers.get("authorization") ?? "";
  return value.startsWith("Bearer ") ? value.slice(7).trim() || null : null;
}

export function pathParts(request: Request): string[] {
  try {
    return new URL(request.url).pathname
      .split("/")
      .filter(Boolean)
      .map((part) => decodeURIComponent(part));
  } catch {
    return [];
  }
}

export async function readJsonRequest(
  request: Request,
  maxBytes: number,
  invalid: string,
  options: { allowEmpty?: boolean; headers?: Record<string, string> } = {},
) {
  const body = await readBoundedJson(request, maxBytes, options);
  if (body.ok) return body;
  return json(
    400,
    { error: body.reason === "too_large" ? "body_too_large" : invalid },
    options.headers,
  );
}

export async function feedbackGate(request: Request, requireOperator: boolean) {
  const access = await operatorAccess(requireOperator ? bearer(request) : null);
  if (access === "disabled") return json(404, { error: "not_found" });
  if (requireOperator && access !== "granted") return json(401, { error: "unauthorized" });
  return null;
}
