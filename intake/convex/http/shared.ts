import { operatorAccess } from "../lib/feedback";
import { readBoundedJson } from "../lib/streams";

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

export async function feedbackGate(
  request: Request,
  requireOperator: boolean,
  headers: Record<string, string> = {},
) {
  const access = await operatorAccess(requireOperator ? bearer(request) : null);
  if (access === "disabled") return json(404, { error: "not_found" }, headers);
  if (requireOperator && access !== "granted") return json(401, { error: "unauthorized" }, headers);
  return null;
}
