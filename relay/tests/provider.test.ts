import { generateKeyPairSync } from "node:crypto";
import { expect, test, vi } from "vitest";
import { configure } from "../provider.ts";

function config() {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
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
