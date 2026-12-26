import { describe, expect, it, vi } from "vitest";
import { createAuthority, createDevice, type AttestOptions } from "./appAttestDevice";
import * as x509 from "@peculiar/x509";
import {
  appsConfig,
  makeReport,
  registerDevice,
  storedReports,
  createBackend,
  expectError,
  leonidaAppleId,
  now,
  registration,
  trustAuthority,
  xenonAppleId,
  type Backend,
} from "./intakeFixture";

const keys = (backend: Backend) => backend.run(({ db }) => db.query("attestKeys").collect());

describe("App Attest registration", () => {
  it.each([
    ["development", "appattestdevelop"],
    ["production", "appattest\0\0\0\0\0\0\0"],
  ] as const)("records the signed %s environment", async (expected, environment) => {
    const backend = createBackend();
    if (expected === "development") vi.stubEnv("APP_ATTEST_ALLOW_DEVELOPMENT", " 1 ");
    const { register, device } = await registration(backend, {
      environment,
    });
    expect((await register()).status).toBe(200);
    expect(await keys(backend)).toMatchObject([
      { keyId: device.keyId, appleAppId: xenonAppleId, environment: expected, counter: 0 },
    ]);
  });

  it.each([
    ["development by default", { environment: "appattestdevelop" }],
    ["a CA leaf", { leafExtension: new x509.BasicConstraintsExtension(true, undefined, true) }],
    [
      "an unknown critical extension",
      { leafExtension: new x509.Extension("1.2.3.4", true, Uint8Array.of(5, 0)) },
    ],
    [
      "a malformed CA boolean",
      { leafExtension: new x509.Extension("2.5.29.19", true, Uint8Array.of(0x30, 4, 1, 2, 0, 0)) },
    ],
    ["a different certified challenge", { certifiedChallenge: "other-challenge" }],
    ["another app's identity", { appId: leonidaAppleId }],
    ["an expired leaf", { validForMs: -360_000 }],
    ["a nonzero initial counter", { initialCounter: 1 }],
    [
      "a certificate for another P-256 key",
      async () => ({ certifiedKey: (await createDevice()).publicKey }),
    ],
  ] as const)("rejects %s", async (_, input) => {
    const backend = createBackend();
    const options: AttestOptions = typeof input === "function" ? await input() : input;
    const invalid = await registration(backend, options);
    await expectError(await invalid.register(), 401, "unauthorized");
    expect(await keys(backend)).toEqual([]);
    expect((await (await registration(backend)).register()).status).toBe(200);
  });

  it("refuses a CA whose key usage excludes certificate signing", async () => {
    const backend = createBackend();
    const issuer = await createAuthority(now, undefined, x509.KeyUsageFlags.digitalSignature);
    const valid = await registration(backend);
    const invalid = await registration(backend, { issuer });
    expect((await valid.register()).status).toBe(200);
    trustAuthority(issuer);
    await expectError(await invalid.register(), 401, "unauthorized");
    expect(await keys(backend)).toMatchObject([{ keyId: valid.device.keyId }]);
  });

  it("refuses development assertions once the app opts out", async () => {
    const backend = createBackend();
    const enabled = JSON.stringify([
      { appId: "xenon", appleAppIds: [xenonAppleId], allowDevelopmentAttest: true },
    ]);
    vi.stubEnv("INTAKE_APPS_JSON", enabled);
    const client = await registerDevice(backend, "xenon", xenonAppleId, {
      environment: "appattestdevelop",
    });
    vi.stubEnv("INTAKE_APPS_JSON", appsConfig());
    const report = makeReport();
    await expectError(await client.submit(report), 401, "unauthorized");
    expect(await storedReports(backend, "xenon")).toEqual([]);
    vi.stubEnv("INTAKE_APPS_JSON", enabled);
    expect((await client.submit(report)).status).toBe(202);
  });

  it.each([
    ["unpadded", (id: string) => id.slice(0, -1)],
    ["extra padding", (id: string) => id + "="],
    ["base64url", () => Buffer.alloc(32, 255).toString("base64url") + "="],
    ["wrong length", () => Buffer.alloc(31).toString("base64")],
    [
      "nonzero padding bits",
      (id: string) => {
        const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        return id.slice(0, -2) + alphabet[alphabet.indexOf(id.at(-2)!) + 1] + "=";
      },
    ],
  ] as const)("refuses %s key IDs before consuming the challenge", async (_, variant) => {
    const backend = createBackend();
    const { device, register } = await registration(backend);
    await expectError(await register(undefined, variant(device.keyId)), 400, "invalid_attestation");
    expect(await keys(backend)).toEqual([]);
    expect((await register()).status).toBe(200);
  });

  it("refuses assertions under a previously stored key ID alias", async () => {
    const backend = createBackend();
    const client = await registerDevice(backend, "xenon", xenonAppleId);
    const [key] = await keys(backend);
    const alias = client.device.keyId.slice(0, -1);
    await backend.run(({ db }) => db.patch(key!._id, { keyId: alias }));
    const report = makeReport();
    await expectError(
      await client.submit(report, { "x-feedback-key-id": alias }),
      401,
      "unauthorized",
    );
    expect((await keys(backend))[0]?.counter).toBe(0);
    await backend.run(({ db }) => db.patch(key!._id, { keyId: client.device.keyId }));
    expect((await client.submit(report)).status).toBe(202);
  });

  it("only trusts the configured root", async () => {
    const backend = createBackend();
    const other = await createAuthority(now);
    const issue = () => registration(backend, { issuer: other });
    await expectError(await (await issue()).register(), 401, "unauthorized");
    expect(await keys(backend)).toEqual([]);
    trustAuthority(other);
    expect((await (await issue()).register()).status).toBe(200);
  });

  it("rejects an expired intermediate with a current leaf and root", async () => {
    const backend = createBackend();
    const issuer = await createAuthority(now, 0);
    trustAuthority(issuer);
    const issue = () => registration(backend, { issuer });
    expect((await (await issue()).register()).status).toBe(200);
    vi.setSystemTime(now + 360_000);
    const expired = await issue();
    await expectError(await expired.register(), 401, "unauthorized");
    expect(await keys(backend)).toHaveLength(1);
  });

  it.each(["trailing bytes", "duplicate fmt"] as const)("rejects CBOR with %s", async (fault) => {
    const backend = createBackend();
    const { attestation, register } = await registration(backend);
    const bytes = Buffer.from(attestation, "base64");
    // Expand the three-entry map with a second, identical fmt entry so
    // accepting either the first or last occurrence would verify the key.
    const invalid =
      fault === "trailing bytes"
        ? Buffer.concat([bytes, Buffer.of(0)])
        : Buffer.concat([
            Buffer.of(0xa4),
            bytes.subarray(1),
            Buffer.from("\x63fmt\x6fapple-appattest"),
          ]);
    await expectError(await register(invalid.toString("base64")), 401, "unauthorized");
    expect(await keys(backend)).toEqual([]);
    expect((await (await registration(backend)).register()).status).toBe(200);
  });

  it("expires challenges at five minutes and consumes a valid challenge once", async () => {
    const backend = createBackend();
    const expired = await registration(backend);
    vi.setSystemTime(now + 300_000);
    await expectError(await expired.register(), 401, "unauthorized");
    expect(await keys(backend)).toEqual([]);
    const fresh = await registration(backend);
    expect((await fresh.register()).status).toBe(200);
    await expectError(await fresh.register(), 401, "unauthorized");
    expect(await keys(backend)).toMatchObject([{ keyId: fresh.device.keyId }]);
  });

  it("charges ten challenges per address per hour", async () => {
    const backend = createBackend();
    const issue = (ip: string) =>
      backend.fetch("/v1/apps/xenon/attest/challenge", {
        method: "POST",
        headers: { "x-forwarded-for": ip },
      });
    for (let i = 0; i < 10; i++) expect((await issue("192.0.2.1")).status).toBe(200);
    const limited = await issue("192.0.2.1");
    await expectError(limited, 429, "rate_limited");
    expect(limited.headers.get("retry-after")).toBe("3600");
    expect(await backend.run(({ db }) => db.query("attestChallenges").collect())).toHaveLength(10);
    expect((await issue("192.0.2.2")).status).toBe(200);
    vi.setSystemTime(now + 3_600_000);
    expect((await issue("192.0.2.1")).status).toBe(200);
  });
});
