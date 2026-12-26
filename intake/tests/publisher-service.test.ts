import { createHmac } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { localOrigin } from "../../bridge/tests/httpServer";
import { createPublisher, loadConfig } from "../publisher/main";
import { now } from "./intakeFixture";
import { publisherSetup } from "./publisherFixture";
import { authorize, coalesce } from "../publisher/service";

const secrets = { github: "g".repeat(32), kanvil: "k".repeat(32) };
const body = Buffer.from('{"ref":"refs/heads/main"}');
const hex = (secret: string, data: string | Buffer) =>
  createHmac("sha256", secret).update(data).digest("hex");

const github = { "x-hub-signature-256": "sha256=" + hex(secrets.github, body) };
const delivery = (timestamp: string) => ({
  "kanvil-timestamp": timestamp,
  "kanvil-signature": "v1=" + hex(secrets.kanvil, timestamp + "." + body),
});

describe("publisher triggers", () => {
  it("runs only for a GitHub delivery signed with the hook secret", () => {
    const signed = {
      "x-github-event": "push",
      ...github,
    };
    expect(authorize("/v1/triggers/github", signed, body, secrets)).toBe("run");
    expect(
      authorize("/v1/triggers/github", { ...signed, "x-github-event": "ping" }, body, secrets),
    ).toBe("ignore");
    expect(authorize("/v1/triggers/github", signed, Buffer.from("{}"), secrets)).toBe("deny");
    expect(authorize("/v1/triggers/kanvil", signed, body, secrets)).toBe("deny");
  });

  it("runs a Kanvil delivery only within five minutes of its signed timestamp", () => {
    const at = (time: number) => delivery(String(time / 1000));
    expect(authorize("/v1/triggers/kanvil", at(now - 300_000), body, secrets, now)).toBe("run");
    expect(authorize("/v1/triggers/kanvil", at(now - 301_000), body, secrets, now)).toBe("deny");
    const moved = { ...at(now), "kanvil-timestamp": String(now / 1000 + 1) };
    expect(authorize("/v1/triggers/kanvil", moved, body, secrets, now)).toBe("deny");
  });

  it.each([String(now / 1000 + 301), "1800000000.0", "0001800000000"])(
    "denies signed Kanvil timestamp %s",
    (timestamp) => {
      expect(authorize("/v1/triggers/kanvil", delivery(timestamp), body, secrets, now)).toBe(
        "deny",
      );
    },
  );

  it("denies ambiguous headers and unknown sources", () => {
    const signed = delivery(String(now / 1000));
    for (const [key, value] of Object.entries(signed)) {
      expect(
        authorize("/v1/triggers/kanvil", { ...signed, [key]: [value] }, body, secrets, now),
      ).toBe("deny");
    }
    expect(authorize("/v1/triggers/other", github, body, secrets, now)).toBe("deny");
  });

  it.each(["short", "é".repeat(71)])(
    "denies signatures with unequal byte lengths (%s)",
    (value) => {
      expect(
        authorize("/v1/triggers/github", { "x-hub-signature-256": value }, body, secrets, now),
      ).toBe("deny");
    },
  );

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

const service = {
  evidence: "https://evidence.example/current",
  githubSecret: secrets.github,
  kanvilSecret: secrets.kanvil,
};

async function configFile() {
  const dir = await mkdtemp(join(tmpdir(), "publisher-"));
  onTestFinished(() => rm(dir, { recursive: true, force: true }));
  const file = join(dir, "config.json");
  vi.stubEnv("PUBLISHER_CONFIG", file);
  return (text: string) => writeFile(file, text);
}

describe("publisher configuration", () => {
  it("requires PUBLISHER_CONFIG", async () => {
    vi.stubEnv("PUBLISHER_CONFIG", undefined);
    await expect(loadConfig()).rejects.toThrow("Missing input");
  });

  it("enforces the 16 KiB limit in UTF-8 bytes", async () => {
    const write = await configFile();
    const json = JSON.stringify({ ...service, evidence: service.evidence + "/é" });
    const full = json + " ".repeat(16 * 1024 - Buffer.byteLength(json));
    await write(full);
    expect((await loadConfig()).evidence).toBe(service.evidence + "/é");
    await write(full + " ");
    await expect(loadConfig()).rejects.toThrow("Invalid input");
  });

  it.each([
    { evidence: "http://evidence.example" },
    { evidence: "ftp://127.0.0.1" },
    { githubSecret: secrets.github.slice(1) },
    { kanvilSecret: secrets.kanvil.slice(1) },
  ])("rejects invalid service settings %j", async (invalid) => {
    const write = await configFile();
    await write(JSON.stringify({ ...service, ...invalid }));
    await expect(loadConfig()).rejects.toThrow("Invalid configuration");
    const valid = { ...service, evidence: "http://127.0.0.1:8081" };
    await write(JSON.stringify(valid));
    expect(await loadConfig()).toEqual(valid);
  });
});

async function startPublisher() {
  const { config, send, evidence } = await publisherSetup(0);
  const write = await configFile();
  await write(JSON.stringify({ ...config, ...service }));
  const { server, reconcile } = createPublisher(await loadConfig());
  const request = fetch;
  const evidenceRequest = vi.fn(async () => Response.json(evidence));
  vi.stubGlobal("fetch", (input: string | URL | Request, init?: RequestInit) =>
    String(input) === service.evidence ? evidenceRequest() : send(input, init),
  );
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const origin = localOrigin(server);
  return {
    request: (path: string, init?: RequestInit) => request(origin + path, init),
    reconcile,
    evidenceRequest,
  };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("publisher HTTP service", () => {
  it("serves liveness without starting a reconcile", async () => {
    const { request, evidenceRequest } = await startPublisher();
    const response = await request("/healthz");
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("ok");
    expect(evidenceRequest).not.toHaveBeenCalled();
  });

  it.each([
    ["github", github],
    ["kanvil", delivery(String(now / 1000))],
  ] as const)("reconciles only authenticated %s deliveries", async (source, headers) => {
    const { request, evidenceRequest } = await startPublisher();
    const post = (payload: string) =>
      request("/v1/triggers/" + source, { method: "POST", headers, body: payload });
    expect((await post("{}")).status).toBe(401);
    expect(evidenceRequest).not.toHaveBeenCalled();
    const failed = Promise.withResolvers<void>();
    const error = vi.spyOn(console, "error").mockImplementation(() => failed.resolve());
    evidenceRequest.mockResolvedValueOnce(new Response(null, { status: 503 }));
    expect((await post(body.toString())).status).toBe(202);
    await failed.promise;
    expect(evidenceRequest).toHaveBeenCalledTimes(1);
    expect(error).toHaveBeenCalledWith("Feedback reconciliation failed");
  });

  it("refuses a delivery larger than 25 MiB before authentication", async () => {
    const { request, evidenceRequest } = await startPublisher();
    const response = await request("/v1/triggers/github", {
      method: "POST",
      body: new Uint8Array(25 * 1024 * 1024 + 1),
    });
    expect(response.status).toBe(413);
    expect(evidenceRequest).not.toHaveBeenCalled();
  });

  it("exposes the last success, last failure and cumulative failures as Prometheus text", async () => {
    const { request, reconcile, evidenceRequest } = await startPublisher();
    const metrics = async () => {
      const response = await request("/metrics");
      expect(response.status).toBe(200);
      expect(response.headers.get("content-type")).toContain("text/plain");
      return response.text();
    };
    expect(await metrics()).toContain("feedback_publisher_failures_total 0\n");
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    evidenceRequest.mockResolvedValueOnce(new Response(null, { status: 503 }));
    await expect(reconcile()).rejects.toThrow("Evidence unavailable");
    expect(error).toHaveBeenCalledWith("Feedback reconciliation failed");
    expect(await metrics()).toContain("feedback_publisher_last_success_timestamp_seconds 0\n");
    vi.setSystemTime(now + 1000);
    await reconcile();
    expect(await metrics()).toBe(
      [
        "# TYPE feedback_publisher_last_success_timestamp_seconds gauge",
        "feedback_publisher_last_success_timestamp_seconds " + (now / 1000 + 1),
        "# TYPE feedback_publisher_last_failure_timestamp_seconds gauge",
        "feedback_publisher_last_failure_timestamp_seconds " + now / 1000,
        "# TYPE feedback_publisher_failures_total counter",
        "feedback_publisher_failures_total 1",
        "",
      ].join("\n"),
    );
  });

  it("doubles failed reconcile delays from one minute up to one hour", async () => {
    const { reconcile, evidenceRequest } = await startPublisher();
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    evidenceRequest.mockImplementation(async () => new Response(null, { status: 503 }));
    await expect(reconcile()).rejects.toThrow("Evidence unavailable");
    let attempts = 1;
    for (const minutes of [1, 2, 4, 8, 16, 32, 60, 60]) {
      await vi.advanceTimersByTimeAsync(minutes * 60_000 - 1);
      expect(evidenceRequest).toHaveBeenCalledTimes(attempts);
      await vi.advanceTimersByTimeAsync(1);
      expect(error).toHaveBeenCalledTimes(++attempts);
    }
  });

  it("returns 404 for unknown trigger paths", async () => {
    const { request, evidenceRequest } = await startPublisher();
    expect((await request("/v1/triggers/other", { method: "POST" })).status).toBe(404);
    expect(evidenceRequest).not.toHaveBeenCalled();
  });
});
