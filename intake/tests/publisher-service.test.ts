import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import { authorize, coalesce } from "../publisher/service";

const secrets = { github: "g".repeat(32), kanvil: "k".repeat(32) };
const body = Buffer.from('{"ref":"refs/heads/main"}');
const hex = (secret: string, data: string | Buffer) =>
  createHmac("sha256", secret).update(data).digest("hex");

describe("publisher triggers", () => {
  it("runs only for a GitHub delivery signed with the hook secret", () => {
    const signed = {
      "x-github-event": "push",
      "x-hub-signature-256": "sha256=" + hex(secrets.github, body),
    };
    expect(authorize("/v1/triggers/github", signed, body, secrets)).toBe("run");
    expect(
      authorize("/v1/triggers/github", { ...signed, "x-github-event": "ping" }, body, secrets),
    ).toBe("ignore");
    expect(authorize("/v1/triggers/github", signed, Buffer.from("{}"), secrets)).toBe("deny");
    expect(authorize("/v1/triggers/kanvil", signed, body, secrets)).toBe("deny");
  });

  it("runs a Kanvil delivery only within five minutes of its signed timestamp", () => {
    const now = 1_800_000_000_000;
    const delivery = (at: number) => {
      const timestamp = String(at / 1000);
      return {
        "kanvil-timestamp": timestamp,
        "kanvil-signature": "v1=" + hex(secrets.kanvil, timestamp + "." + body),
      };
    };
    expect(authorize("/v1/triggers/kanvil", delivery(now - 300_000), body, secrets, now)).toBe(
      "run",
    );
    expect(authorize("/v1/triggers/kanvil", delivery(now - 301_000), body, secrets, now)).toBe(
      "deny",
    );
    const moved = { ...delivery(now), "kanvil-timestamp": String(now / 1000 + 1) };
    expect(authorize("/v1/triggers/kanvil", moved, body, secrets, now)).toBe("deny");
  });

  it("coalesces triggers during a run into one rerun that starts after it", async () => {
    const gates: (() => void)[] = [];
    let runs = 0;
    let rerun!: () => void;
    const rerunStarted = new Promise<void>((resolve) => (rerun = resolve));
    const trigger = coalesce(async () => {
      if (++runs === 2) rerun();
      await new Promise<void>((resolve) => gates.push(resolve));
    });
    const first = trigger();
    const [second, third] = [trigger(), trigger()];
    expect(second).toBe(third);
    expect(runs).toBe(1);
    gates[0]();
    await first;
    await rerunStarted;
    gates[1]();
    await second;
    expect(runs).toBe(2);
  });
});
