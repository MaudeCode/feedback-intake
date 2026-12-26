import { execFileSync, spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, test } from "vitest";

const repo = join(import.meta.dirname, "../..");
const settings = "WAKE_ENABLED=true\nRELAY_IMAGE=old\nRELAY_HOST=push.example.test\n";
let root: string, host: string, log: string;

// Stand-ins record each command. The one named by FAIL exits with an error.
const stub = `#!/bin/sh
echo "$(basename "$0") $*" >> "$LOG"
case "$*" in
  "image inspect"*) echo "ghcr.io/maudecode/feedback-relay@sha256:abc" ;;
  *--images) echo "docker.io/library/caddy:2" ;;
  *--services) printf '%s\\n' caddy relay-a relay-b ;;
esac
# FAIL spares the release that ran before.
case "$*" in *"$FAIL"*) grep -qs '^RELAY_IMAGE=old$' .env ;; esac
`;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "install-release-"));
  host = join(root, "host");
  log = join(root, "log");
  for (const dir of ["host", "units", "bin", "checkout/relay"])
    mkdirSync(join(root, dir), { recursive: true });
  cpSync(join(repo, "install-release"), join(root, "checkout/install-release"));
  cpSync(join(repo, "relay/deploy"), join(root, "checkout/relay/deploy"), { recursive: true });
  for (const name of ["docker", "systemctl", "sleep"]) {
    writeFileSync(join(root, "bin", name), stub);
    chmodSync(join(root, "bin", name), 0o755);
  }
  writeFileSync(join(host, ".env"), settings);
  const git = (...args: string[]) =>
    execFileSync(
      "git",
      ["-c", "user.name=Fixture", "-c", "user.email=fixture@example.test", ...args],
      {
        cwd: join(root, "checkout"),
        env: { ...process.env, GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" },
      },
    );
  git("init", "-q");
  git("add", ".");
  git("commit", "-qm", "release");
  git("tag", "v1.2.3");
});
afterEach(() => rmSync(root, { recursive: true, force: true }));

const install = (fail = "nothing fails") =>
  spawnSync("./install-release", {
    cwd: join(root, "checkout"),
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: `${join(root, "bin")}:${process.env.PATH}`,
      RELAY_DIR: host,
      SYSTEMD_DIR: join(root, "units"),
      LOG: log,
      FAIL: fail,
    },
  });

const up = "docker compose up --detach --wait --wait-timeout 120";
const all = `${up} --remove-orphans`;
const oneByOne = [`${up} relay-a`, "sleep 3", `${up} relay-b`, "sleep 3", all];
const reload = "docker compose exec -T caddy caddy reload --config /etc/caddy/Caddyfile";
const services = () =>
  readFileSync(log, "utf8")
    .split("\n")
    .filter((command) => /compose (down|up|exec)|systemctl (re)?start|sleep/.test(command));
const env = () => readFileSync(join(host, ".env"), "utf8");
// Leave a host that runs an earlier release with the same files.
function installed() {
  expect(install().status).toBe(0);
  writeFileSync(join(host, ".env"), settings);
  writeFileSync(join(host, "release/release"), "old\n");
  rmSync(log);
}

test("installs the tag's image by digest and keeps the host's settings", () => {
  const { status, stderr } = install();
  expect(status, stderr).toBe(0);
  expect(env()).toBe(
    "WAKE_ENABLED=true\nRELAY_HOST=push.example.test\n" +
      "RELAY_IMAGE=ghcr.io/maudecode/feedback-relay:1.2.3@sha256:abc\n",
  );
  for (const file of ["Caddyfile", "compose.yaml", "egress.sh"])
    expect(readFileSync(join(host, file), "utf8")).toBe(
      readFileSync(join(repo, "relay/deploy", file), "utf8"),
    );
  expect(readFileSync(join(host, "release/release"), "utf8")).toBe(
    'feedback_relay_image_info{image="ghcr.io/maudecode/feedback-relay:1.2.3@sha256:abc"} 1\n',
  );
});

test("replaces one relay at a time while Caddy and the firewall keep running", () => {
  installed();
  const { status, stderr } = install();
  expect(status, stderr).toBe(0);
  expect(services()).toEqual([
    "systemctl start feedback-relay-egress.service",
    ...oneByOne,
    reload,
  ]);
});

test.each(["host/egress.sh", "units/feedback-relay-egress.service"])(
  "stops everything first when %s changed",
  (file) => {
    installed();
    writeFileSync(join(root, file), "older\n");
    expect(install().status).toBe(0);
    expect(services()).toEqual([
      "docker compose down --remove-orphans",
      "systemctl restart feedback-relay-egress.service",
      all,
    ]);
  },
);

test.each(["pull", "config --quiet", "caddy validate"])(
  "leaves the running relays alone when %s fails",
  (fail) => {
    installed();
    writeFileSync(join(host, "Caddyfile"), "running\n");
    expect(install(fail).status).not.toBe(0);
    expect(env()).toBe(settings);
    expect(readFileSync(join(host, "Caddyfile"), "utf8")).toBe("running\n");
    expect(services()).toEqual([]);
  },
);

test.each(["relay-a", "relay-b", "caddy reload"])(
  "restores the release before it when %s fails",
  (fail) => {
    installed();
    writeFileSync(join(host, "Caddyfile"), "running\n");
    expect(install(fail).status).not.toBe(0);
    expect(env()).toBe(settings);
    expect(readFileSync(join(host, "Caddyfile"), "utf8")).toBe("running\n");
    expect(readFileSync(join(host, "release/release"), "utf8")).toBe("old\n");
    expect(services().slice(-6)).toEqual([...oneByOne, reload]);
    expect(services()).not.toContain("docker compose down --remove-orphans");
  },
);

test("restores a changed firewall with the relays stopped", () => {
  installed();
  writeFileSync(join(host, "egress.sh"), "older\n");
  expect(install("compose up").status).not.toBe(0);
  expect(readFileSync(join(host, "egress.sh"), "utf8")).toBe("older\n");
  expect(services().slice(-3)).toEqual([
    "docker compose down --remove-orphans",
    "systemctl restart feedback-relay-egress.service",
    all,
  ]);
});
