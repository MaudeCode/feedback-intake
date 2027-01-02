import { internal } from "../_generated/api";
import type { ActionCtx } from "../_generated/server";
import { isEnvironmentAllowed, parseKeyId, verifyAssertion } from "../lib/appAttest";
import type { AppDefinition } from "../lib/apps";
import { base64ToBytes, sha256 } from "../lib/crypto";

/** The attested key that signed this request body; `null` when refused, `undefined` when none is claimed. */
export async function authenticateAssertion(
  ctx: ActionCtx,
  app: AppDefinition,
  request: Request,
  rawBody: Uint8Array,
): Promise<{ keyId: string; counter: number } | null | undefined> {
  const keyId = request.headers.get("x-feedback-key-id");
  const assertionHeader = request.headers.get("x-feedback-assertion")?.trim();
  if (keyId === null && assertionHeader === undefined) return undefined;
  if (!keyId || !assertionHeader || !parseKeyId(keyId)) return null;
  const assertionBytes = base64ToBytes(assertionHeader);
  if (!assertionBytes) return null;
  const storedKey = await ctx.runQuery(internal.attest.key, { appSlug: app.appId, keyId });
  if (!storedKey || !isEnvironmentAllowed(storedKey.environment, app.allowDevelopmentAttest))
    return null;
  const pathname = new URL(request.url).pathname;
  const bodyHash = await sha256(rawBody);
  const clientData = `POST\n${pathname}\n${bodyHash}`;
  const counter = await verifyAssertion({
    assertion: assertionBytes,
    clientData,
    publicKey: storedKey.publicKey,
    appId: storedKey.appleAppId,
  });
  return counter === null ? null : { keyId, counter };
}
