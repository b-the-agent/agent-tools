import assert from "node:assert/strict";
import { test } from "node:test";
import { mkdtemp, chmod, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { execFile } from "node:child_process";
import {
  buildTunnelArgs,
  renderIngressYaml,
  startTunnel,
  validateTunnelConfig,
} from "../src/tunnel.js";

async function setup(t) {
  const dir = await mkdtemp(join(tmpdir(), "portal-tunnel-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const env = {
    PATH: process.env.PATH,
    HOME: dir,
    XDG_CONFIG_HOME: join(dir, "config"),
    XDG_STATE_HOME: join(dir, "state"),
  };
  const run = (args, pin = "012345\n") =>
    new Promise((resolve) => {
      const child = execFile(
        process.execPath,
        ["src/cli.js", ...args],
        { env },
        (error, stdout, stderr) => resolve({ error, stdout, stderr }),
      );
      child.stdin.end(pin);
    });
  return { dir, env, run, path: join(dir, "config/portal/config.json") };
}

const initArgs = (dir, extra = []) => [
  "init",
  "--domain",
  "preview.example.com",
  "--workspace",
  dir,
  "--pin-stdin",
  ...extra,
];

test("init records token tunnel mode as a file reference, never the token", async (t) => {
  const { dir, run, path } = await setup(t);
  const tokenFile = join(dir, "tunnel-token");
  await writeFile(tokenFile, "st-token-123\n");
  const result = await run([
    ...initArgs(dir),
    "--tunnel-mode",
    "token",
    "--tunnel-token-file",
    tokenFile,
  ]);
  assert.equal(result.error, null, result.stderr);
  const config = JSON.parse(await readFile(path, "utf8"));
  assert.deepEqual(config.tunnel, {
    enabled: true,
    mode: "token",
    binary: "cloudflared",
    tokenFile,
  });
  assert.ok(!JSON.stringify(config).includes("st-token-123"));
});

test("init validates tunnel options and refuses partial definitions", async (t) => {
  const { dir, run, path } = await setup(t);
  const cases = [
    [["--tunnel-mode", "magic"], /Tunnel mode must be/],
    [
      ["--tunnel-mode", "token", "--tunnel-token-file", "relative/token"],
      /absolute/,
    ],
    [["--tunnel-mode", "credentials"], /valid tunnelId/],
    [
      [
        "--tunnel-mode",
        "credentials",
        "--tunnel-id",
        "not-a-uuid",
        "--tunnel-credentials-file",
        "/abs/creds.json",
      ],
      /valid tunnelId/,
    ],
    [
      [
        "--tunnel-mode",
        "credentials",
        "--tunnel-id",
        "d26a1a9d-1a1f-4a0f-9d3e-9b2b6f4a1c22",
      ],
      /absolute/,
    ],
  ];
  for (const [extra, pattern] of cases) {
    const result = await run(initArgs(dir, extra));
    assert.ok(result.error, `expected failure for ${extra.join(" ")}`);
    assert.match(result.stderr, pattern);
    await assert.rejects(readFile(path), { code: "ENOENT" });
  }
});

test("renderIngressYaml routes login first, wildcard portals second, 404 last", () => {
  const yaml = renderIngressYaml(
    {
      enabled: true,
      mode: "credentials",
      binary: "cloudflared",
      tunnelId: "d26a1a9d-1a1f-4a0f-9d3e-9b2b6f4a1c22",
      credentialsFile: "/abs/creds.json",
    },
    {
      domain: "preview.example.com",
      loginHost: "login.preview.example.com",
      port: 8787,
    },
  );
  const order = yaml.indexOf("login.preview.example.com");
  const wildcard = yaml.indexOf('"*.preview.example.com"');
  const fallback = yaml.indexOf("http_status:404");
  assert.ok(order >= 0 && wildcard > order && fallback > wildcard);
  assert.match(yaml, /tunnel: "d26a1a9d-1a1f-4a0f-9d3e-9b2b6f4a1c22"/);
  assert.match(yaml, /credentials-file: "\/abs\/creds\.json"/);
  assert.match(yaml, /http:\/\/127\.0\.0\.1:8787/g);
});

test("token tunnel keeps the secret out of argv; credentials mode points at config", () => {
  const token = {
    enabled: true,
    mode: "token",
    binary: "cloudflared",
    tokenFile: "/abs/token",
  };
  assert.deepEqual(buildTunnelArgs(token), [
    "cloudflared",
    "tunnel",
    "--no-autoupdate",
    "run",
  ]);
  const credentials = {
    enabled: true,
    mode: "credentials",
    binary: "cloudflared",
    tunnelId: "d26a1a9d-1a1f-4a0f-9d3e-9b2b6f4a1c22",
    credentialsFile: "/abs/creds.json",
  };
  const args = buildTunnelArgs(credentials, {
    configFile: "/state/cloudflared.yml",
  });
  assert.ok(args.includes("--config"));
  assert.ok(args.includes("/state/cloudflared.yml"));
  assert.throws(
    () => validateTunnelConfig({ mode: "token", binary: "cloudflared" }),
    /tunnelTokenFile/,
  );
});

test("daemon stops its managed cloudflared child on shutdown", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "portal-cloudflared-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const binary = join(dir, "cloudflared-fake.sh");
  await writeFile(
    binary,
    "#!/bin/sh\ntrap 'exit 0' TERM\necho fake connector up\nwhile true; do sleep 0.2; done\n",
    { mode: 0o755 },
  );
  await chmod(binary, 0o755);
  const tokenFile = join(dir, "token");
  await writeFile(tokenFile, "st-token-abc\n");
  const config = {
    domain: "preview.example.com",
    loginHost: "login.preview.example.com",
    port: 8787,
    stateDir: dir,
    tunnel: {
      enabled: true,
      mode: "token",
      binary,
      tokenFile,
    },
  };
  const tunnel = await startTunnel(config);
  assert.equal(tunnel.status().running, true);
  await tunnel.stop();
  assert.equal(tunnel.status().running, false);
});

test("startTunnel fails fast when the binary cannot run", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "portal-tunnel-bad-"));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const config = {
    domain: "preview.example.com",
    loginHost: "login.preview.example.com",
    port: 8787,
    stateDir: dir,
    tunnel: {
      enabled: true,
      mode: "token",
      binary: "/nonexistent/cloudflared",
      tokenFile: join(dir, "token"),
    },
  };
  await assert.rejects(
    startTunnel(config),
    /cloudflared exited immediately|ENOENT|spawn/,
  );
});
