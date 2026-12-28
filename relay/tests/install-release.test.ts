import { execFileSync, spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, test } from "vitest";

const repo = join(import.meta.dirname, "../..");
const settings = "WAKE_ENABLED=true\nRELAY_IMAGE=old\nTS_IP=100.64.0.1\n";
let root: string, host: string, log: string;

// Stand-ins record each command. The one named by FAIL exits with an error.
const stub = `#!/bin/sh
if [ "\${0##*/}" = timeout ]; then shift; exec "$@"; fi
echo "\${0##*/} $*" >> "$LOG"
# FAIL spares the release that ran before.
case "$*" in *"$FAIL"*) grep -qs '^RELAY_IMAGE=old$' .env || exit 1 ;; esac
case "$*" in
  "image inspect"*) echo "ghcr.io/maudecode/feedback-relay@sha256:abc" ;;
  *--images) echo "docker.io/library/caddy:2" ;;
  *--services)
    if grep -q '^GATEWAY_IMAGE=' .env; then printf '%s\\n' gateway-a gateway-b; fi
    printf '%s\\n' caddy relay-a relay-b ;;
  *" address") echo "2: tailscale0 inet 100.64.0.1/32" ;;
  *"ps --format"*"$UNHEALTHY") echo unhealthy ;;
esac
`;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), "install-release-"));
  host = join(root, "host");
  log = join(root, "log");
  for (const dir of ["host", "units", "bin", "checkout/relay"])
    mkdirSync(join(root, dir), { recursive: true });
  cpSync(join(repo, "install-release"), join(root, "checkout/install-release"));
  cpSync(join(repo, "relay/deploy"), join(root, "checkout/relay/deploy"), { recursive: true });
  const commands = "docker systemctl sleep flock timeout sysctl iptables ip curl".split(" ");
  writeFileSync(join(root, "stub"), stub);
  chmodSync(join(root, "stub"), 0o755);
  for (const name of commands) symlinkSync(join(root, "stub"), join(root, "bin", name));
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

const run = (command: string, cwd: string, fail = "nothing fails", unhealthy = "none") =>
  spawnSync(command, {
    cwd: join(root, cwd),
    encoding: "utf8",
    env: {
      ...process.env,
      PATH: `${join(root, "bin")}:${process.env.PATH}`,
      RELAY_DIR: host,
      SYSTEMD_DIR: join(root, "units"),
      LOG: log,
      FAIL: fail,
      UNHEALTHY: unhealthy,
    },
  });
const install = (fail?: string) => run("./install-release", "checkout", fail);
const heal = (fail?: string, unhealthy?: string) => run("./heal.sh", "host", fail, unhealthy);

const up = "docker compose up --detach --wait --wait-timeout 120";
const all = `${up} --remove-orphans`;
const oneByOne = [`${up} relay-a`, "sleep 3", `${up} relay-b`, "sleep 3", all];
const reload = "docker compose exec -T caddy caddy reload --config /etc/caddy/Caddyfile";
const services = () =>
  readFileSync(log, "utf8")
    .split("\n")
    .filter((command) => /compose (down|up|exec)|systemctl restart|sleep 3$/.test(command));
const env = () => readFileSync(join(host, ".env"), "utf8");
const oldRelease = 'feedback_relay_image_info{image="old"} 1\n';
// Leave a host that runs an earlier release with the same files.
function installed() {
  expect(install().status).toBe(0);
  writeFileSync(join(host, ".env"), settings);
  writeFileSync(join(host, "release/release"), oldRelease);
  rmSync(log);
}

test("installs the tag's image by digest and keeps the host's settings", () => {
  const { status, stderr } = install();
  expect(status, stderr).toBe(0);
  expect(env()).toBe(
    "WAKE_ENABLED=true\nTS_IP=100.64.0.1\n" +
      "RELAY_IMAGE=ghcr.io/maudecode/feedback-relay:1.2.3@sha256:abc\n",
  );
  for (const file of ["Caddyfile", "compose.yaml", "egress.sh", "heal.sh"])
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
  expect(services()).toEqual([...oneByOne, reload]);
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
      ...oneByOne,
      reload,
    ]);
  },
);

test.each(["feedback-relay:1.2.3", "config --quiet", "caddy validate"])(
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
    expect(readFileSync(join(host, "release/release"), "utf8")).toBe(oldRelease);
    expect(services().slice(-6)).toEqual([...oneByOne, reload]);
    expect(services()).not.toContain("docker compose down --remove-orphans");
  },
);

test("restores a changed firewall with the relays stopped", () => {
  installed();
  writeFileSync(join(host, "egress.sh"), "older\n");
  expect(install("compose up").status).not.toBe(0);
  expect(readFileSync(join(host, "egress.sh"), "utf8")).toBe("older\n");
  expect(services().slice(-9)).toEqual([
    "docker compose down --remove-orphans",
    "systemctl restart feedback-relay-egress.service",
    all,
    ...oneByOne,
    reload,
  ]);
});

const replaceCaddy = "docker compose up --detach --no-deps --force-recreate caddy";
test.each([
  ["Docker", "ps --quiet", "systemctl restart docker"],
  ["a firewall rule", "FEEDBACK-RELAY -j DROP", "systemctl restart feedback-relay-egress.service"],
  ["Tailscale", "address", "systemctl restart tailscaled"],
  ["Caddy", "http://127.0.0.1", replaceCaddy],
])("repairs %s and keeps the relays running", (_part, broken, repair) => {
  expect(install().status).toBe(0);
  rmSync(log);
  const { status, stderr } = heal(broken);
  expect(status, stderr).toBe(0);
  expect(services()).toEqual([repair, ...oneByOne, reload]);
});

test("replaces a hung relay only", () => {
  expect(install().status).toBe(0);
  rmSync(log);
  expect(heal(undefined, "relay-b").status).toBe(0);
  expect(services()).toEqual(
    [...oneByOne, reload].map((command) =>
      command.endsWith("relay-b") ? `${up} --force-recreate relay-b` : command,
    ),
  );
});

test("finishes an interrupted release and only then reports it", () => {
  installed();
  writeFileSync(join(host, ".env"), settings.replace("old", "new"));
  expect(heal("up --detach --wait --wait-timeout 120 relay-b").status).not.toBe(0);
  expect(readFileSync(join(host, "release/release"), "utf8")).toBe(oldRelease);
  expect(heal().status).toBe(0);
  expect(readFileSync(join(host, "release/release"), "utf8")).toContain('image="new"');
});

test("rolls both gateway copies independently and repairs a hung copy", () => {
  installed();
  mkdirSync(join(host, "gateway-config"));
  for (const name of ["github", "apple-42", "peer-a", "peer-b"])
    writeFileSync(join(host, "gateway-config", name), name.repeat(10));
  writeFileSync(join(host, ".env"), settings + "GATEWAY_HOST=hooks.example.com\n");
  const result = install();
  expect(result.status, result.stderr).toBe(0);
  const rollout = [`${up} gateway-a`, "sleep 3", `${up} gateway-b`, "sleep 3", ...oneByOne, reload];
  expect(services()).toEqual(rollout);
  expect(env()).toContain("GATEWAY_IMAGE=ghcr.io/maudecode/feedback-gateway:1.2.3@sha256:abc");
  rmSync(log);
  expect(heal(undefined, "gateway-b").status).toBe(0);
  expect(services()).toEqual(
    rollout.map((c) => (c.endsWith("gateway-b") ? `${up} --force-recreate gateway-b` : c)),
  );
  rmSync(log);
  writeFileSync(join(host, ".env"), env().replace(/^RELAY_IMAGE=.*$/m, "RELAY_IMAGE=old"));
  expect(install("gateway-a").status).not.toBe(0);
  expect(services()).toEqual([`${up} gateway-a`, ...rollout]);
  expect(env()).toContain("RELAY_IMAGE=old");
});
