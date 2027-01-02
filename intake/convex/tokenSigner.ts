"use node";

import { constants, createPrivateKey, privateDecrypt } from "node:crypto";
import { v } from "convex/values";

import { internalAction } from "./_generated/server";
import { tokenIssuers } from "./lib/tokens";

/**
 * RFC 9474 BlindSign: the raw RSA private-key operation, which the Convex runtime's Web Crypto lacks.
 * OpenSSL blinds it against timing and checks the result. The key is read here so it never becomes an argument.
 */
export const sign = internalAction({
  args: { appSlug: v.string(), issuerKeyId: v.string(), blindedMessages: v.array(v.bytes()) },
  returns: v.array(v.bytes()),
  handler: async (_ctx, { appSlug, issuerKeyId, blindedMessages }) => {
    const issuer = (await tokenIssuers(appSlug)).find(({ keyId }) => keyId === issuerKeyId);
    if (!issuer) throw new Error("token_issuer_key");
    const key = createPrivateKey({
      key: Buffer.from(issuer.privateKey),
      format: "der",
      type: "pkcs8",
    });
    return blindedMessages.map(
      (message) =>
        Uint8Array.from(
          privateDecrypt({ key, padding: constants.RSA_NO_PADDING }, Buffer.from(message)),
        ).buffer,
    );
  },
});
