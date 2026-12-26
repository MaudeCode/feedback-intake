import { generateKeyPairSync } from "node:crypto";
import { expect, test, vi } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { readStartup } from "../main.ts";
import { configure } from "../provider.ts";

function config(namedCurve = "P-256") {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve });
  return {
    topic: "example.one",
    signalKey: "ab".repeat(32),
    providers: ["sandbox", "production"].map((environment) => ({
      environment,
      team: "AAAAAAAAAA",
      keyId: "BBBBBBBBBB",
      signingKey: privateKey.export({ type: "pkcs8", format: "pem" }),
    })),
  };
}

test("direct APNs sends only a collapsed background wake on the configured host", async () => {
  const { apps, clients } = configure(JSON.stringify([config()]));
  try {
    expect(clients.map((c) => c.host)).toEqual([
      "api.sandbox.push.apple.com",
      "api.push.apple.com",
    ]);
    const requests: unknown[] = [];
    for (const client of clients) {
      vi.spyOn(client.client, "request").mockImplementation((async (req: unknown) => {
        requests.push(req);
        return { statusCode: 200, headers: {}, body: { dump: async () => {} } };
      }) as typeof client.client.request);
    }
    for (const route of apps[0].routes)
      expect(await route.send("cd".repeat(32), 1800000300)).toBe("sent");
    expect(requests).toHaveLength(2);
    for (const req of requests)
      expect(req).toMatchObject({
        method: "POST",
        path: "/3/device/" + "cd".repeat(32),
        headers: {
          "apns-topic": "example.one",
          "apns-push-type": "background",
          "apns-priority": "5",
          "apns-expiration": "1800000300",
          "apns-collapse-id": "feed-update",
        },
        body: '{"aps":{"content-available":1}}',
      });
  } finally {
    await Promise.all(clients.map((c) => c.close()));
  }
});

test.each([
  [410, "Unregistered", "invalid"],
  [400, "BadDeviceToken", "invalid"],
  [400, "DeviceTokenNotForTopic", "invalid"],
  [403, "Forbidden", "failed"],
  [429, "TooManyRequests", "retry"],
  [503, "ServiceUnavailable", "retry"],
] as const)(
  "maps provider %s %s to %s without returning device data",
  async (statusCode, reason, result) => {
    const { apps, clients } = configure(JSON.stringify([config()]));
    try {
      expect(apps).toHaveLength(1);
      const client = clients[0];
      vi.spyOn(client.client, "request").mockImplementation((async (_request: unknown) => ({
        statusCode,
        headers: {},
        body: { json: async (_request: unknown) => ({ reason }) },
      })) as typeof client.client.request);
      expect(await apps[0].routes[0].send("ab".repeat(32), 1800000300)).toBe(result);
    } finally {
      await Promise.all(clients.map((c) => c.close()));
    }
  },
);

test("a transport exception without an APNs response is retryable", async () => {
  const { apps, clients } = configure(JSON.stringify([config()]));
  try {
    vi.spyOn(clients[0], "send").mockRejectedValue(new Error("offline"));
    expect(await apps[0].routes[0].send("ab".repeat(32), 1800000300)).toBe("retry");
  } finally {
    await Promise.all(clients.map((c) => c.close()));
  }
});

test("requires at least one configured topic", () => {
  expect(() => configure("[]")).toThrow("missing configuration");
});

test.each([-1, 1.5, 25, "1", null])(
  "refuses an invalid minimum prefix length %j",
  (minPrefixLength) => {
    expect(() => configure(JSON.stringify([{ ...config(), minPrefixLength }]))).toThrow(
      "invalid app",
    );
  },
);

test.each(["topic", "signalKey"] as const)("refuses a duplicate %s across apps", (field) => {
  const app = config();
  const second = { ...app, topic: "example.two", signalKey: "ef".repeat(32), [field]: app[field] };
  expect(() => configure(JSON.stringify([app, second]))).toThrow("invalid app");
});

test.each([
  ["team", { team: "short" }],
  ["keyId", { keyId: "lowercase1" }],
  ["environment", { environment: "production" }],
  ["signing key", { signingKey: config("P-384").providers[0].signingKey }],
] as const)("refuses an invalid or duplicate provider %s", (_, change) => {
  const app = config();
  Object.assign(app.providers[0], change);
  expect(() => configure(JSON.stringify([app]))).toThrow("invalid provider");
});

test("validates startup paths, enablement and independent storage key before listening", async () => {
  const dir = mkdtempSync(join(tmpdir(), "wake-startup-"));
  const env = {
    WAKE_DATABASE: join(dir, "db"),
    WAKE_ENABLED: "false",
    WAKE_KEY_FILE: join(dir, "key"),
    WAKE_CONFIG_FILE: join(dir, "apps"),
  };
  try {
    const app = { ...config(), minPrefixLength: 24 };
    writeFileSync(env.WAKE_CONFIG_FILE, JSON.stringify([app]));
    writeFileSync(env.WAKE_KEY_FILE, "zz".repeat(32));
    expect(() => readStartup(env)).toThrow("invalid storage key");
    writeFileSync(env.WAKE_KEY_FILE, app.signalKey);
    expect(() => readStartup(env)).toThrow("storage key reused");
    const key = "cd".repeat(32);
    writeFileSync(env.WAKE_KEY_FILE, key + "\n");
    expect(() => readStartup({ ...env, WAKE_DATABASE: "local.db" })).toThrow(
      "invalid relay environment",
    );
    expect(() => readStartup({ ...env, WAKE_ENABLED: "yes" })).toThrow("invalid relay environment");
    const startup = readStartup({ ...env, WAKE_MAX_SUBSCRIPTIONS: "123" });
    try {
      expect(startup).toMatchObject({
        path: env.WAKE_DATABASE,
        enabled: false,
        key: Buffer.from(key, "hex"),
        maxSubscriptions: 123,
        apps: [{ id: app.topic, minPrefixLength: 24 }],
      });
    } finally {
      await Promise.all(startup.clients.map((c) => c.close()));
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
