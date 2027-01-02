import { internal } from "../_generated/api";
import type { ActionCtx } from "../_generated/server";
import type { AppDefinition } from "../lib/apps";
import { base64ToBytes, bytesToBase64 } from "../lib/crypto";
import { record } from "../lib/feedback";
import { isBlindedMessage, maximumTokenBatch, tokenIssuers } from "../lib/tokens";
import { authenticateAssertion } from "./attestation";
import { json, rateLimited, readJsonRequest } from "./shared";

/** The app's issuer public keys, so anyone can compare them with the key an app build pins. */
export async function publishTokenKeys(app: AppDefinition | null) {
  const issuers = app ? await tokenIssuers(app.appId) : [];
  if (!issuers.length) return json(404, { error: "not_found" });
  return json(200, { issuerKeys: issuers.map(({ publicKey }) => bytesToBase64(publicKey)) });
}

/** Signs one batch of blinded tokens for an attested key. Nothing that appears in a token is visible here. */
export async function issueTokens(ctx: ActionCtx, request: Request, app: AppDefinition) {
  const body = await readJsonRequest(request, 8 * 1_024, "invalid_request");
  if (body instanceof Response) return body;
  const fields = record(body.value, ["issuerKeyId", "blindedMessages"]);
  const messages = fields?.blindedMessages;
  if (
    !fields ||
    !Array.isArray(messages) ||
    messages.length < 1 ||
    messages.length > maximumTokenBatch
  )
    return json(400, { error: "invalid_request" });

  const attested = await authenticateAssertion(ctx, app, request, body.raw);
  if (!attested) return json(401, { error: "unauthorized" });
  const issuer = (await tokenIssuers(app.appId)).find(({ keyId }) => keyId === fields.issuerKeyId);
  if (!issuer) return json(404, { error: "unknown_issuer_key" });
  const blindedMessages: ArrayBuffer[] = [];
  for (const message of messages as unknown[]) {
    const bytes = typeof message === "string" ? base64ToBytes(message) : null;
    if (!bytes || !isBlindedMessage(issuer, bytes)) return json(400, { error: "invalid_request" });
    blindedMessages.push(bytes.buffer);
  }

  const admitted = await ctx.runMutation(internal.attest.admitTokens, {
    appSlug: app.appId,
    ...attested,
    count: blindedMessages.length,
    now: Date.now(),
  });
  if (admitted.status === "unauthorized") return json(401, { error: "unauthorized" });
  if (admitted.status === "rate_limited") return rateLimited(admitted.retryAfterMs);
  const signatures = await ctx.runAction(internal.tokenSigner.sign, {
    appSlug: app.appId,
    issuerKeyId: issuer.keyId,
    blindedMessages,
  });
  return json(200, {
    blindSignatures: signatures.map((signature) => bytesToBase64(new Uint8Array(signature))),
  });
}
