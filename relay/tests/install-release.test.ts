import { execFileSync, spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  existsSync,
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
esac
case "$*" in *"$FAIL"*) exit 1 ;; esac
`;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "install-release-"));
  host = join(root, "host");
  log = join(root, "log");
  for (const dir of ["host", "units", "bin", "checkout/relay"])
    mkdirSync(join(root, dir), { recursive: true });
  cpSync(join(repo, "install-release"), join(root, "checkout/install-release"));
  cpSync(join(repo, "relay/deploy"), join(root, "checkout/relay/deploy"), { recursive: true });
  for (const name of ["docker", "systemctl"]) {
    writeFileSync(join(root, "bin", name), stub);
    chmodSync(join(root, "bin", name), 0o755);
  }
  writeFileSync(join(host, ".env"), settings);
  writeFileSync(join(host, "compose.yaml"), "running\n");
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

const services = () =>
  readFileSync(log, "utf8")
    .split("\n")
    .filter((command) => /compose (down|up)|systemctl (re)?start/.test(command));

test("installs the tag's image by digest, keeps the host's settings and restores the firewall before starting", () => {
  const { status, stderr } = install();
  expect(status, stderr).toBe(0);
  expect(readFileSync(join(host, ".env"), "utf8")).toBe(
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
  expect(services()).toEqual([
    "docker compose down",
    "systemctl restart feedback-relay-egress",
    "docker compose up --detach --wait --wait-timeout 120",
  ]);
});

test("keeps Caddy and the firewall running when only the relay changed", () => {
  install();
  rmSync(log);
  const { status, stderr } = install();
  expect(status, stderr).toBe(0);
  expect(services()).toEqual([
    "systemctl start feedback-relay-egress",
    "docker compose up --detach --wait --wait-timeout 120",
  ]);
});

test.each(["host/Caddyfile", "host/egress.sh", "units/feedback-relay-egress.service"])(
  "stops everything first when %s changed",
  (file) => {
    install();
    writeFileSync(join(root, file), "older\n");
    rmSync(log);
    install();
    expect(services().slice(0, 2)).toEqual([
      "docker compose down",
      "systemctl restart feedback-relay-egress",
    ]);
  },
);

test.each(["pull", "config --quiet", "caddy validate"])(
  "leaves the running relay alone when %s fails",
  (fail) => {
    expect(install(fail).status).not.toBe(0);
    expect(readFileSync(join(host, ".env"), "utf8")).toBe(settings);
    expect(readFileSync(join(host, "compose.yaml"), "utf8")).toBe("running\n");
    expect(readFileSync(log, "utf8")).not.toContain("compose down");
  },
);

test("reports a relay that never becomes healthy, and not as the installed release", () => {
  expect(install("compose up").status).not.toBe(0);
  expect(existsSync(join(host, "release/release"))).toBe(false);
});
