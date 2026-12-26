import { createECDH, createHash, randomBytes } from "node:crypto";
import { vi } from "vitest";
import { createBackend, registerDevice, operatorToken, xenonAppleId, now } from "./intakeFixture";

export function followRequest() {
  const pair = createECDH("prime256v1");
  const secret = randomBytes(32).toString("base64url");
  return {
    secret,
    key: pair,
    follow: {
      version: 1,
      issuedAt: now,
      publicKey: pair.generateKeys().toString("base64url"),
      verifier: createHash("sha256").update(secret).digest("base64url"),
    },
  };
}

export const root = "/v1/apps/xenon";
export const day = 86_400_000;
export const inbox = { ticketId: "ticket-1", kanvilProjectId: "project-1" };

export async function setupFollow(enabled = true, limits?: Parameters<typeof createBackend>[0]) {
  vi.stubEnv(
    "INTAKE_APPS_JSON",
    JSON.stringify([
      {
        appId: "xenon",
        appleAppIds: [xenonAppleId],
        anonymousVerifiedReports: true,
        allowFollowing: enabled,
      },
    ]),
  );
  const backend = createBackend(limits);
  const { submit } = await registerDevice(backend, "xenon", xenonAppleId);
  const rows = () => backend.run((ctx) => ctx.db.query("feedbackFollows").collect());
  const ack = (id: string, identity?: typeof inbox) =>
    backend.fetch(`/v1/feedback/${id}/ack`, {
      method: "POST",
      headers: { authorization: `Bearer ${operatorToken}`, "content-type": "application/json" },
      body: JSON.stringify({ ticketKey: "IN-1", inbox: identity }),
    });
  const revoke = (secret: string) =>
    backend.fetch(root + "/follow/revoke", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ secret }),
    });
  return { backend, submit, rows, ack, revoke };
}
