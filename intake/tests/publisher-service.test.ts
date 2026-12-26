import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer, request as post } from "node:http";
import { connect } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, onTestFinished, vi } from "vitest";
import { listen, localOrigin, server } from "../../bridge/tests/httpServer";
import { createPublisher, loadConfig } from "../publisher/main";
import { followRequest } from "./followFixture";
import { makeReport, now } from "./intakeFixture";
import { publisherSetup } from "./publisherFixture";
import { authorize, coalesce } from "../publisher/service";

const secrets = { github: "g".repeat(32), kanvil: "k".repeat(32) };
const body = Buffer.from('{"ref":"refs/heads/main"}');
const chunks = [body.subarray(0, 3), body.subarray(3)];
const hex = (secret: string, data: string | Buffer) =>
  createHmac("sha256", secret).update(data).digest("hex");

const github = { "x-hub-signature-256": "sha256=" + hex(secrets.github, body) };
const delivery = (timestamp: string) => ({
  "kanvil-timestamp": timestamp,
  "kanvil-signature": "v1=" + hex(secrets.kanvil, timestamp + "." + body),
});

describe("publisher triggers", () => {
  it("runs only for a GitHub delivery signed with the hook secret", async () => {
    const signed = {
      "x-github-event": "push",
      ...github,
    };
    expect(await authorize("/v1/triggers/github", signed, chunks, secrets)).toBe("run");
    expect(
      await authorize(
        "/v1/triggers/github",
        { ...signed, "x-github-event": "ping" },
        chunks,
        secrets,
      ),
    ).toBe("ignore");
    expect(await authorize("/v1/triggers/github", signed, [Buffer.from("{}")], secrets)).toBe(
      "deny",
    );
    expect(await authorize("/v1/triggers/kanvil", signed, chunks, secrets)).toBe("deny");
  });

  it("runs a Kanvil delivery only within five minutes of its signed timestamp", async () => {
    const at = (time: number) => delivery(String(time / 1000));
    expect(await authorize("/v1/triggers/kanvil", at(now - 300_000), chunks, secrets, now)).toBe(
      "run",
    );
    expect(await authorize("/v1/triggers/kanvil", at(now - 301_000), chunks, secrets, now)).toBe(
      "deny",
    );
    const moved = { ...at(now), "kanvil-timestamp": String(now / 1000 + 1) };
    expect(await authorize("/v1/triggers/kanvil", moved, chunks, secrets, now)).toBe("deny");
  });

  it.each([String(now / 1000 + 301), "1800000000.0", "0001800000000"])(
    "denies signed Kanvil timestamp %s",
    async (timestamp) => {
      expect(
        await authorize("/v1/triggers/kanvil", delivery(timestamp), chunks, secrets, now),
      ).toBe("deny");
    },
  );

  it("denies ambiguous headers and unknown sources", async () => {
    const signed = delivery(String(now / 1000));
    for (const [key, value] of Object.entries(signed)) {
      expect(
        await authorize("/v1/triggers/kanvil", { ...signed, [key]: [value] }, chunks, secrets, now),
      ).toBe("deny");
    }
    expect(await authorize("/v1/triggers/other", github, chunks, secrets, now)).toBe("deny");
  });

  it.each(["short", "é".repeat(71)])(
    "denies signatures with unequal byte lengths (%s)",
    async (value) => {
      expect(
        await authorize(
          "/v1/triggers/github",
          { "x-hub-signature-256": value },
          chunks,
          secrets,
          now,
        ),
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
  vi.stubEnv("PORT", undefined);
  return (text: string) => writeFile(file, text);
}

describe("publisher configuration", () => {
  it("requires PUBLISHER_CONFIG", async () => {
    vi.stubEnv("PUBLISHER_CONFIG", undefined);
    await expect(loadConfig()).rejects.toThrow("Missing input");
  });

  it.each(["", "0", "-1", "65536", "1.5", "1e3", " 80"])("rejects PORT %j", async (port) => {
    const write = await configFile();
    await write(JSON.stringify(service));
    vi.stubEnv("PORT", port);
    await expect(loadConfig()).rejects.toThrow("Invalid configuration");
    vi.stubEnv("PORT", "65535");
    expect((await loadConfig()).port).toBe(65535);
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
    { evidence: "https://user@evidence.example" },
    { evidence: "https://:pass@evidence.example" },
    { evidence: service.evidence + "?query" },
    { evidence: service.evidence + "#fragment" },
    { githubSecret: secrets.github.slice(1) },
    { kanvilSecret: secrets.kanvil.slice(1) },
  ])("rejects invalid service settings %j", async (invalid) => {
    const write = await configFile();
    await write(JSON.stringify({ ...service, ...invalid }));
    await expect(loadConfig()).rejects.toThrow("Invalid configuration");
    const valid = { ...service, evidence: "http://127.0.0.1:8081" };
    await write(JSON.stringify(valid));
    expect(await loadConfig()).toEqual({ ...valid, port: 8080 });
  });
});

async function startPublisher() {
  const { config, send, evidence, submit } = await publisherSetup(0);
  const write = await configFile();
  await write(JSON.stringify({ ...config, ...service }));
  const { server, reconcile } = createPublisher(await loadConfig());
  const request = fetch;
  const evidenceRequest = vi.fn(async (_init?: RequestInit) => Response.json(evidence));
  vi.stubGlobal("fetch", (input: string | URL | Request, init?: RequestInit) =>
    String(input) === service.evidence ? evidenceRequest(init) : send(input, init),
  );
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const origin = localOrigin(server);
  return {
    origin,
    submit,
    evidence,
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
  it("drains the active reconciliation on SIGTERM without retrying its failure", async () => {
    const started = Promise.withResolvers<void>();
    const release = Promise.withResolvers<void>();
    const evidence = await server(async (_, res) => {
      started.resolve();
      await release.promise;
      res.writeHead(503).end();
    });
    const write = await configFile();
    await write(JSON.stringify({ ...service, evidence }));
    const probe = createServer();
    const port = new URL(await listen(probe)).port;
    await new Promise((resolve) => probe.close(resolve));
    const child = spawn(
      process.execPath,
      [fileURLToPath(new URL("../publisher/main.ts", import.meta.url))],
      {
        env: { PORT: port, PUBLISHER_CONFIG: process.env.PUBLISHER_CONFIG },
      },
    );
    let errors = "";
    child.stderr.on("data", (chunk) => (errors += chunk));
    const exited = once(child, "close");
    try {
      await Promise.race([started.promise, exited]);
      expect(child.exitCode).toBeNull();
      const idle = connect(Number(port), "127.0.0.1");
      onTestFinished(() => {
        idle.destroy();
      });
      await once(idle, "connect");
      idle.write("GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
      await once(idle, "data");
      const closed = once(idle, "close");
      child.kill("SIGTERM");
      await closed;
      release.resolve();
      expect(await exited).toEqual([0, null]);
      expect(errors.trim()).toBe("Feedback reconciliation failed");
    } finally {
      release.resolve();
      child.kill("SIGKILL");
      await exited;
    }
  });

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

  // Waiting for 100 Continue distinguishes refusal at the headers from reading the upload.
  function preflight(origin: string, source: string, headers: Record<string, string>) {
    const req = post(origin + "/v1/triggers/" + source, {
      method: "POST",
      headers: { Expect: "100-continue", ...headers },
    });
    onTestFinished(() => {
      req.destroy();
    });
    return new Promise<number>((resolve, reject) => {
      req.on("error", reject);
      req.on("continue", () => resolve(100));
      req.on("response", (res) => {
        res.resume();
        resolve(res.statusCode!);
      });
      req.flushHeaders();
    });
  }

  it.each([
    ["github?extra", github, 404],
    ["github", {}, 401],
    ["github", { "x-hub-signature-256": "é".repeat(71) }, 401],
    ["kanvil", delivery(String(now / 1000 - 301)), 401],
    ["github", { ...github, "content-length": String(25 * 1024 * 1024 + 1) }, 413],
  ] as const)("refuses %s headers %# before accepting a body", async (source, headers, status) => {
    const { origin, evidenceRequest } = await startPublisher();
    expect(await preflight(origin, source, headers)).toBe(status);
    expect(await preflight(origin, "github", github)).toBe(100);
    expect(evidenceRequest).not.toHaveBeenCalled();
  });

  it("limits concurrent webhook uploads while keeping health available", async () => {
    const { origin, request } = await startPublisher();
    for (let i = 0; i < 16; i++) expect(await preflight(origin, "github", github)).toBe(100);
    expect(await preflight(origin, "github", github)).toBe(503);
    expect((await request("/healthz")).status).toBe(200);
  });

  it("closes an oversized chunked delivery at 25 MiB", async () => {
    const { origin, evidenceRequest } = await startPublisher();
    const req = post(origin + "/v1/triggers/github", { method: "POST", headers: github });
    const received = once(req, "response");
    try {
      const block = Buffer.alloc(1024 * 1024);
      for (let i = 0; i < 25; i++) req.write(block);
      req.write("!"); // The server must reject the upload without waiting for its end.
      const [response] = await received;
      response.resume();
      expect(response.statusCode).toBe(413);
      expect(response.headers.connection).toBe("close");
      expect(evidenceRequest).not.toHaveBeenCalled();
    } finally {
      req.destroy();
    }
  });

  it("polls pending acknowledgements every minute after recovering from an error", async () => {
    const { submit, reconcile, evidenceRequest } = await startPublisher();
    await submit(makeReport({ follow: followRequest().follow }));
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    evidenceRequest.mockResolvedValueOnce(new Response(null, { status: 503 }));
    await expect(reconcile()).rejects.toThrow("Evidence unavailable");
    // Finish both successful runs before advancing the clock. The next
    // failure also starts at one minute, regardless of earlier attempts.
    await reconcile();
    await reconcile();
    evidenceRequest.mockImplementation(async () => new Response(null, { status: 503 }));
    for (const failures of [2, 3]) {
      await vi.advanceTimersByTimeAsync(59_999);
      expect(error).toHaveBeenCalledTimes(failures - 1);
      await vi.advanceTimersByTimeAsync(1);
      expect(error).toHaveBeenCalledTimes(failures);
    }
  });

  it("resets error backoff on a fresh signed delivery even if evidence is still down", async () => {
    const { request, reconcile, evidenceRequest } = await startPublisher();
    const failed = Promise.withResolvers<void>();
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    evidenceRequest.mockImplementation(async () => new Response(null, { status: 503 }));
    await expect(reconcile()).rejects.toThrow("Evidence unavailable");
    await vi.advanceTimersByTimeAsync(60_000);
    expect(error).toHaveBeenCalledTimes(2);
    error.mockImplementationOnce(() => failed.resolve());
    expect(
      (await request("/v1/triggers/github", { method: "POST", headers: github, body })).status,
    ).toBe(202);
    await failed.promise;
    await vi.advanceTimersByTimeAsync(59_999);
    expect(error).toHaveBeenCalledTimes(3);
    await vi.advanceTimersByTimeAsync(1);
    expect(error).toHaveBeenCalledTimes(4);
  });

  it("publishes evidence five minutes ahead but rejects later or regressing observations", async () => {
    const { evidence, reconcile } = await startPublisher();
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    evidence.observedAt = now + 300_001;
    await expect(reconcile()).rejects.toThrow("Invalid evidence");
    evidence.observedAt = now + 300_000;
    await reconcile();
    evidence.observedAt--;
    await expect(reconcile()).rejects.toThrow("Invalid evidence");
    expect(error).toHaveBeenCalledTimes(2);
  });

  it("fetches fresh evidence without credentials", async () => {
    const { reconcile, evidenceRequest } = await startPublisher();
    await reconcile();
    expect(evidenceRequest).toHaveBeenCalledWith(
      expect.objectContaining({
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
      }),
    );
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
