import { createHash, generateKeyPairSync } from "node:crypto";
import { publicVerif, TOKEN_TYPES, TokenChallenge } from "@cloudflare/privacypass-ts";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { internal } from "../convex/_generated/api";
import { tokenIssuers, verifyToken } from "../convex/lib/tokens";
import releaseInfo from "../convex/releaseInfo.json";
import schema from "../convex/schema";
import { followRequest } from "./followFixture";
import {
  type Backend,
  createBackend,
  diagnostics,
  expectError,
  imageAttachment,
  makeReport,
  operatorToken,
  png,
  registerDevice,
  storedReports,
  upload,
  xenonAppleId,
} from "./intakeFixture";
import rfc from "./rfc9578-type2.json";
import fixture from "./token-v1.json";

const issuerKey = Buffer.from(rfc.issuerPublicKey, "base64");
const issuerKeyId = createHash("sha256").update(issuerKey).digest("base64url");
const bytes = (hex: string) => Uint8Array.from(Buffer.from(hex, "hex"));
const sha256 = (value: Uint8Array) => createHash("sha256").update(value).digest();
const day = 86_400_000;

beforeEach(() => {
  vi.stubEnv("FEEDBACK_TOKEN_ISSUER_KEYS_XENON", rfc.issuerPrivateKey);
});

function otherIssuer() {
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  return privateKey.export({ format: "der", type: "pkcs8" }).toString("base64");
}

/** Blinds with Cloudflare's RFC 9578 client, so the service is checked against an independent implementation. */
async function blindedTokens(count: number, app = "xenon", publicKey: Uint8Array = issuerKey) {
  const pending = await Promise.all(
    Array.from({ length: count }, async () => {
      const client = new publicVerif.Client(publicVerif.BlindRSAMode.PSS);
      const { value } = TOKEN_TYPES.BLIND_RSA;
      const challenge = new TokenChallenge(value, "feedback-intake", new Uint8Array(), [app]);
      const { blindedMsg } = await client.createTokenRequest(challenge, publicKey);
      return { client, blindedMsg };
    }),
  );
  return {
    request: {
      issuerKeyId: sha256(publicKey).toString("base64url"),
      blindedMessages: pending.map(({ blindedMsg }) => Buffer.from(blindedMsg).toString("base64")),
    },
    async finalize(response: Response) {
      expect(response.status).toBe(200);
      const { blindSignatures } = (await response.json()) as { blindSignatures: string[] };
      expect(blindSignatures).toHaveLength(count);
      return await Promise.all(
        pending.map(async ({ client }, index) => {
          const signature = Uint8Array.from(Buffer.from(blindSignatures[index]!, "base64"));
          const token = await client.finalize(client.deserializeTokenResponse(signature));
          return Buffer.from(token.serialize()).toString("base64url");
        }),
      );
    },
  };
}

function send(
  backend: Backend,
  token: string,
  report: unknown,
  { app = "xenon", ...headers }: Record<string, string> = {},
) {
  return backend.fetch(`/v1/apps/${app}/feedback`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-feedback-token": token, ...headers },
    body: JSON.stringify(report),
  });
}

async function setup(count = 2) {
  const backend = createBackend();
  const xenon = await registerDevice(backend, "xenon", xenonAppleId);
  const batch = await blindedTokens(count);
  const tokens = await batch.finalize(await xenon.post("tokens", batch.request));
  return { backend, xenon, tokens };
}

function report(overrides: Record<string, unknown> = {}) {
  return makeReport({ installId: undefined, ...overrides });
}

async function rows(backend: Backend) {
  return await backend.run(async (ctx) =>
    (
      await Promise.all(
        (Object.keys(schema.tables) as (keyof typeof schema.tables)[]).map((table) =>
          ctx.db.query(table).collect(),
        ),
      )
    ).flat(),
  );
}

describe("one-time tokens", () => {
  it("signs and verifies the RFC 9578 blind RSA vectors", async () => {
    const [issuer] = await tokenIssuers("xenon");
    expect(Buffer.from(issuer!.publicKey).toString("base64")).toBe(rfc.issuerPublicKey);
    const backend = createBackend();
    for (const vector of rfc.vectors) {
      // TokenRequest is the type (2 bytes), a truncated key ID (1 byte) and the blinded message.
      const blinded = bytes(vector.request).slice(3);
      const [signature] = await backend.action(internal.tokenSigner.sign, {
        appSlug: "xenon",
        issuerKeyId,
        blindedMessages: [blinded.buffer],
      });
      expect(Buffer.from(signature!).toString("hex")).toBe(vector.response);
      const token = bytes(vector.token);
      const digest = sha256(bytes(vector.challenge));
      const encoded = Buffer.from(token).toString("base64url");
      expect(await verifyToken(encoded, [issuer!], digest)).toEqual({
        issuerKeyId,
        nonce: Buffer.from(token.subarray(2, 34)).toString("base64url"),
      });
      token[2]! ^= 1;
      const forged = Buffer.from(token).toString("base64url");
      expect(await verifyToken(forged, [issuer!], digest)).toBeNull();
    }
  });

  it("accepts the token the Swift client produced", async () => {
    const response = await send(createBackend(), fixture.token, report());
    expect(response.status).toBe(202);
  });

  it("leaves two reports from one key nothing in common but app, version and issuer key", async () => {
    const logged = (["log", "info", "warn", "error", "debug"] as const).map((level) =>
      vi.spyOn(console, level),
    );
    const { backend, xenon, tokens } = await setup();
    // Every string one report sends, stores, counts against or logs.
    async function trace(token: string, name: string) {
      const before = new Set((await rows(backend)).map((row) => JSON.stringify(row)));
      for (const log of logged) log.mockClear();
      const payload = report({
        title: `Title ${name}`,
        body: `Body ${name}`,
        diagnostics: `Shields ${name}`,
        follow: followRequest().follow,
        client: {
          platform: "ios",
          appVersion: "2.0.0",
          diagnosticReports: diagnostics([`frame ${name}`]),
        },
        attachments: [imageAttachment(Buffer.concat([png, Buffer.from(name)]))],
      });
      const headers = { "x-feedback-token": token };
      const response = await send(backend, token, payload);
      expect(response.status).toBe(202);
      // A changed row without its own ID: the app-wide counters are the same rows for everyone.
      const written = (await rows(backend))
        .filter((row) => !before.has(JSON.stringify(row)))
        .map(({ _id, ...row }) => row);
      const strings = new Set<string>();
      JSON.stringify(
        [headers, payload, written, logged.map((log) => log.mock.calls)],
        (_key, value) => {
          if (typeof value === "string") strings.add(value);
          return value as unknown;
        },
      );
      return strings;
    }
    const first = await trace(tokens[0]!, "one");
    vi.setSystemTime(Date.now() + 60_000);
    const second = await trace(tokens[1]!, "two");

    const shared = [...first].filter((value) => second.has(value));
    const constants = [
      // Fixed words of the format, the same for every report from every install.
      "ios",
      "bug",
      "crash",
      "image/png",
      "verified",
      "uploading",
      "awaiting",
      "2026-12-10T00:00:00Z",
      "2026-12-10T01:00:00Z",
      "42",
      releaseInfo.version,
      "feedback:xenon:global",
      "feedback:all:global",
      "feedback-bytes:xenon:global",
      "feedback-bytes:all:global",
    ];
    expect(shared.filter((value) => !constants.includes(value)).sort()).toEqual(
      ["xenon", "2.0.0", issuerKeyId].sort(),
    );
    expect([...first].some((value) => value.startsWith("feedback-bytes:xenon:token:"))).toBe(true);
    for (const value of [...first, ...second]) expect(value).not.toContain(xenon.device.keyId);
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
  });

  it("sees nothing at issuance that a spent token carries", async () => {
    const backend = createBackend();
    const xenon = await registerDevice(backend, "xenon", xenonAppleId);
    const batch = await blindedTokens(1);
    const response = await xenon.post("tokens", batch.request);
    const issuance = [
      JSON.stringify(await rows(backend)),
      ...[
        ...batch.request.blindedMessages,
        ...((await response.clone().json()) as { blindSignatures: string[] }).blindSignatures,
      ].map((value) => Buffer.from(value, "base64").toString("hex")),
    ].join("\n");
    expect(issuance).toContain(`tokens:xenon:key:${xenon.device.keyId}`);
    const [value] = await batch.finalize(response);
    const token = Buffer.from(value!, "base64url");
    for (const part of [token.subarray(2, 34), token.subarray(98)])
      for (const encoding of ["hex", "base64", "base64url"] as const)
        expect(issuance).not.toContain(part.toString(encoding));
    expect((await send(backend, value!, report())).status).toBe(202);
  });

  it("accepts a token once", async () => {
    const { backend, tokens } = await setup();
    expect((await send(backend, tokens[0]!, report())).status).toBe(202);
    await expectError(await send(backend, tokens[0]!, report()), 401, "unauthorized");
    expect(await storedReports(backend, "xenon")).toHaveLength(1);
    expect((await send(backend, tokens[1]!, report())).status).toBe(202);
  });

  it("limits how many tokens one key gets in a day", async () => {
    const backend = createBackend();
    const [xenon, other] = [
      await registerDevice(backend, "xenon", xenonAppleId),
      await registerDevice(backend, "xenon", xenonAppleId),
    ];
    const { request } = await blindedTokens(10);
    expect((await xenon.post("tokens", request)).status).toBe(200);
    expect((await xenon.post("tokens", request)).status).toBe(200);
    const limited = await xenon.post("tokens", {
      ...request,
      blindedMessages: request.blindedMessages.slice(0, 1),
    });
    await expectError(limited, 429, "rate_limited");
    expect(limited.headers.get("retry-after")).toBe("86400");
    expect((await other.post("tokens", request)).status).toBe(200);
    vi.setSystemTime(Date.now() + day);
    expect((await xenon.post("tokens", request)).status).toBe(200);
  });

  it("refuses tokens to a revoked key", async () => {
    const { backend, xenon } = await setup(1);
    const { request } = await blindedTokens(1);
    expect((await xenon.post("tokens", request)).status).toBe(200);
    await backend.mutation(internal.attest.revokeKey, {
      appSlug: "xenon",
      keyId: xenon.device.keyId,
    });
    await expectError(await xenon.post("tokens", request), 401, "unauthorized");
  });

  it("returns the original report to a retry with its spent token, even after it aged out", async () => {
    const { backend, tokens } = await setup();
    const original = report();
    const { reportId } = (await (await send(backend, tokens[0]!, original)).json()) as {
      reportId: string;
    };
    const retry = async (token: string) => {
      const response = await send(backend, token, original);
      expect(response.status).toBe(202);
      expect(await response.json()).toEqual({ reportId });
    };
    await retry(tokens[0]!);
    // A client that lost track of the first token still reaches its report, and keeps the second.
    await retry(tokens[1]!);
    expect(await storedReports(backend, "xenon")).toHaveLength(1);

    const acknowledged = await backend.fetch(`/v1/feedback/${reportId}/ack`, {
      method: "POST",
      headers: { authorization: `Bearer ${operatorToken}`, "content-type": "application/json" },
      body: JSON.stringify({ ticketKey: "IN-1" }),
    });
    expect(acknowledged.status).toBe(200);
    vi.setSystemTime(Date.now() + 8 * day);
    await backend.mutation(internal.cleanup.prune, {});
    expect(await storedReports(backend, "xenon")).toHaveLength(0);
    await retry(tokens[0]!);
    await expectError(
      await send(backend, tokens[0]!, { ...original, title: "Changed" }),
      409,
      "idempotency_conflict",
    );
    expect(await storedReports(backend, "xenon")).toHaveLength(0);
    expect((await send(backend, tokens[1]!, report())).status).toBe(202);
  });

  it.each([
    ["with anonymous verified reports", true],
    ["without them", false],
  ])("files a verified, followed report with evidence for an app %s", async (_name, anonymous) => {
    vi.stubEnv(
      "INTAKE_APPS_JSON",
      JSON.stringify([
        {
          appId: "xenon",
          appleAppIds: [xenonAppleId],
          allowFollowing: true,
          anonymousVerifiedReports: anonymous,
        },
      ]),
    );
    const { backend, tokens } = await setup(1);
    const response = await send(
      backend,
      tokens[0]!,
      report({
        installId: makeReport().installId,
        follow: followRequest().follow,
        client: { platform: "ios", diagnosticReports: diagnostics() },
        attachments: [imageAttachment()],
      }),
    );
    expect(response.status).toBe(202);
    const { reportId, follow, attachments } = await response.json();
    expect(follow).toBe("accepted");
    expect((await upload(backend, reportId, attachments[0].uploadToken)).status).toBe(200);
    const [stored] = await storedReports(backend, "xenon");
    expect(stored).toMatchObject({ tier: "verified", hasDiagnosticReports: true });
    for (const field of ["keyId", "installHash"]) expect(stored).not.toHaveProperty(field);
    expect(stored!.payload).not.toHaveProperty("installId");
    await backend.finishAllScheduledFunctions(vi.runAllTimers);
  });

  it("refuses a token beside a key, from another app or under a retired key", async () => {
    const { backend, xenon, tokens } = await setup(1);
    const [token] = tokens;
    await expectError(
      await xenon.submit(report(), { "x-feedback-token": token! }),
      401,
      "unauthorized",
    );
    // The blinded request hides that it names another app, so neither app may accept the token.
    vi.stubEnv("FEEDBACK_TOKEN_ISSUER_KEYS_LEONIDA", otherIssuer());
    const batch = await blindedTokens(1, "leonida");
    const [foreign] = await batch.finalize(await xenon.post("tokens", batch.request));
    for (const app of ["xenon", "leonida"])
      await expectError(await send(backend, foreign!, report(), { app }), 401, "unauthorized");
    vi.stubEnv("FEEDBACK_TOKEN_ISSUER_KEYS_XENON", otherIssuer());
    await expectError(await send(backend, token!, report()), 401, "unauthorized");
    expect(await rows(backend)).not.toContainEqual(expect.objectContaining({ tier: "verified" }));
    vi.stubEnv("FEEDBACK_TOKEN_ISSUER_KEYS_XENON", rfc.issuerPrivateKey);
    expect((await send(backend, token!, report())).status).toBe(202);
  });

  it("refuses an issuer key that another app also loads", async () => {
    const { backend, tokens } = await setup(1);
    vi.stubEnv("FEEDBACK_TOKEN_ISSUER_KEYS_LEONIDA", `${otherIssuer()} ${rfc.issuerPrivateKey}`);
    const shared = "token_issuer_key_shared";
    await expect(backend.fetch("/v1/apps/xenon/tokens")).rejects.toThrow(shared);
    await expect(send(backend, tokens[0]!, report())).rejects.toThrow(shared);

    // These two IDs map to one variable name.
    vi.stubEnv("INTAKE_APPS_JSON", JSON.stringify([{ appId: "foo-bar" }, { appId: "foo_bar" }]));
    vi.stubEnv("FEEDBACK_TOKEN_ISSUER_KEYS_FOO_BAR", otherIssuer());
    await expect(backend.fetch("/v1/apps/foo-bar/tokens")).rejects.toThrow(shared);
  });

  it("publishes every issuer key and honors both during a rotation", async () => {
    vi.stubEnv("FEEDBACK_TOKEN_ISSUER_KEYS_XENON", `${rfc.issuerPrivateKey}\n${otherIssuer()}`);
    const backend = createBackend();
    const xenon = await registerDevice(backend, "xenon", xenonAppleId);
    const published = await backend.fetch("/v1/apps/xenon/tokens");
    expect(published.status).toBe(200);
    const { issuerKeys } = (await published.json()) as { issuerKeys: string[] };
    expect(issuerKeys).toHaveLength(2);
    expect(issuerKeys[0]).toBe(rfc.issuerPublicKey);
    for (const key of issuerKeys) {
      const publicKey = Uint8Array.from(Buffer.from(key, "base64"));
      const batch = await blindedTokens(1, "xenon", publicKey);
      const [token] = await batch.finalize(await xenon.post("tokens", batch.request));
      expect((await send(backend, token!, report())).status).toBe(202);
    }
    expect((await backend.fetch("/v1/apps/leonida/tokens")).status).toBe(404);
  });

  it("refuses malformed issuance before charging the key", async () => {
    const backend = createBackend();
    const xenon = await registerDevice(backend, "xenon", xenonAppleId);
    const { request } = await blindedTokens(1);
    const [message] = request.blindedMessages;
    for (const blindedMessages of [
      [],
      Array.from({ length: 11 }, () => message),
      [Buffer.alloc(255, 1).toString("base64")],
      [Buffer.alloc(256, 0xff).toString("base64")],
      [7],
    ])
      await expectError(
        await xenon.post("tokens", { ...request, blindedMessages }),
        400,
        "invalid_request",
      );
    await expectError(
      await xenon.post("tokens", { ...request, issuerKeyId: "other" }),
      404,
      "unknown_issuer_key",
    );
    const unsigned = await backend.fetch("/v1/apps/xenon/tokens", {
      method: "POST",
      body: JSON.stringify(request),
    });
    await expectError(unsigned, 401, "unauthorized");
    expect(JSON.stringify(await rows(backend))).not.toContain("tokens:xenon:key:");
    expect((await xenon.post("tokens", request)).status).toBe(200);
  });
});
