import { createPrivateKey } from "node:crypto";
import { ApnsClient, ApnsError, Errors, Host, SilentNotification } from "apns2";
import type { App, Route } from "./relay.ts";

function routeFor(client: ApnsClient, environment: Route["environment"], topic: string): Route {
  return {
    topic,
    environment,
    async send(token, expiration) {
      try {
        await client.send(new SilentNotification(token, { expiration, collapseId: "feed-update" }));
        return "sent";
      } catch (error) {
        // The library's errors include the notification and device token. Never emit them.
        if (!(error instanceof ApnsError)) return "retry";
        if (
          error.statusCode === 410 ||
          error.reason === Errors.badDeviceToken ||
          error.reason === Errors.deviceTokenNotForTopic
        )
          return "invalid";
        if (error.statusCode === 429 || error.statusCode >= 500) return "retry";
        return "failed";
      }
    },
  };
}

export function configure(raw: string) {
  const clients: ApnsClient[] = [];
  const apps: App[] = [];
  const config = JSON.parse(raw);
  if (!Array.isArray(config) || !config.length) throw new Error("missing configuration");
  for (const { topic, signalKey, providers } of config) {
    if (
      typeof topic !== "string" ||
      !/^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/.test(topic) ||
      typeof signalKey !== "string" ||
      !/^[a-f0-9]{64}$/.test(signalKey) ||
      apps.some((a) => a.id === topic || a.signalKey.toString("hex") === signalKey) ||
      !Array.isArray(providers) ||
      !providers.length
    )
      throw new Error("invalid app");
    const routes: Route[] = [];
    for (const { environment, team, keyId, signingKey } of providers) {
      const identifier = (value: unknown) =>
        typeof value === "string" && /^[A-Z0-9]{10}$/.test(value);
      if (
        (environment !== "sandbox" && environment !== "production") ||
        routes.some((r) => r.environment === environment) ||
        !identifier(team) ||
        !identifier(keyId) ||
        typeof signingKey !== "string" ||
        createPrivateKey(signingKey).asymmetricKeyDetails?.namedCurve !== "prime256v1"
      )
        throw new Error("invalid provider");
      const client = new ApnsClient({
        host: environment === "sandbox" ? Host.development : Host.production,
        team,
        keyId,
        signingKey,
        defaultTopic: topic,
        requestTimeout: 10000,
      });
      clients.push(client);
      routes.push(routeFor(client, environment, topic));
    }
    apps.push({ id: topic, signalKey: Buffer.from(signalKey, "hex"), routes });
  }
  return { clients, apps };
}
