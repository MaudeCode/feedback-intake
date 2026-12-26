import { createHmac, timingSafeEqual } from "node:crypto";

// One reconcile at a time. Triggers during a run share one queued rerun that
// starts after it, so every event is covered by a run that began after it arrived.
export function coalesce(task: () => Promise<void>) {
  let running: Promise<void> | null = null;
  let queued: Promise<void> | null = null;
  const start = () => {
    const run: Promise<void> = task().finally(() => {
      if (running === run) running = null;
    });
    running = run;
    return run;
  };
  return (): Promise<void> => {
    if (!running) return start();
    queued ??= running
      .catch(() => {})
      .then(() => {
        queued = null;
        return start();
      });
    return queued;
  };
}

function same(a: string, b: string) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);
  return left.length === right.length && timingSafeEqual(left, right);
}

// GitHub allows a delivery up to 25 MiB.
export const deliveryLimit = 25 * 1024 * 1024;
export const triggerPaths = { github: "/v1/triggers/github", kanvil: "/v1/triggers/kanvil" };
export type Secrets = { github: string; kanvil: string };
type Headers = Record<string, string | string[] | undefined>;
const header = (h: Headers, name: string) => {
  const value = h[name];
  return typeof value === "string" ? value : "";
};

// Verify the original bytes without parsing or retaining the payload. Only start
// reading after the source and signed headers pass preflight.
export async function authorize(
  path: string,
  headers: Headers,
  body: AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
  secrets: Secrets,
  now = Date.now(),
): Promise<"run" | "ignore" | "deny" | "oversized"> {
  const github = path === triggerPaths.github;
  if (!github && path !== triggerPaths.kanvil) return "deny";
  const signature = header(headers, github ? "x-hub-signature-256" : "kanvil-signature");
  const prefix = github ? "sha256=" : "v1=";
  if (!signature.startsWith(prefix) || !/^[a-f0-9]{64}$/u.test(signature.slice(prefix.length)))
    return "deny";
  const mac = createHmac("sha256", github ? secrets.github : secrets.kanvil);
  if (!github) {
    const timestamp = header(headers, "kanvil-timestamp");
    if (!/^\d{1,12}$/u.test(timestamp) || Math.abs(now / 1000 - Number(timestamp)) > 300)
      return "deny";
    mac.update(timestamp + ".");
  }
  let size = 0;
  for await (const chunk of body) {
    size += chunk.byteLength;
    if (size > deliveryLimit) return "oversized";
    mac.update(chunk);
  }
  if (!same(signature, prefix + mac.digest("hex"))) return "deny";
  return github && header(headers, "x-github-event") === "ping" ? "ignore" : "run";
}
