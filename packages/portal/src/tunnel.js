import { readFile, writeFile } from "node:fs/promises";
import { isAbsolute, join } from "node:path";
import { spawn } from "node:child_process";
import { setTimeout as delay } from "node:timers/promises";

// Standalone ingress through a Cloudflare Tunnel, replacing an external reverse proxy.
// Two provisioning styles:
//   - "token":      `cloudflared tunnel run` with TUNNEL_TOKEN passed through the child
//                    environment (never argv); public hostnames are configured remotely in
//                    the Cloudflare dashboard as http://localhost:<port> wildcards.
//   - "credentials": portal writes a local ingress config (login host, wildcard portals,
//                    catch-all 404) and runs `cloudflared tunnel --config <file> run`;
//                    DNS routes are set up once with `cloudflared tunnel route dns`.
// The cloudflared binary is user-installed and never downloaded here.

const tunnelIdPattern = /^[a-f0-9-]{36}$/i;

export function validateTunnelConfig(tunnel) {
  if (!tunnel || typeof tunnel !== "object")
    throw new Error("Tunnel configuration must be an object");
  if (tunnel.mode !== "token" && tunnel.mode !== "credentials")
    throw new Error('Tunnel mode must be "token" or "credentials"');
  if (typeof tunnel.binary !== "string" || !tunnel.binary)
    throw new Error("Tunnel binary must be a non-empty string");
  if (tunnel.mode === "token") {
    if (typeof tunnel.tokenFile !== "string" || !isAbsolute(tunnel.tokenFile))
      throw new Error("Token tunnels require an absolute tunnelTokenFile path");
    return;
  }
  if (!tunnelIdPattern.test(tunnel.tunnelId ?? ""))
    throw new Error("Credential tunnels require a valid tunnelId");
  if (
    typeof tunnel.credentialsFile !== "string" ||
    !isAbsolute(tunnel.credentialsFile)
  )
    throw new Error(
      "Credential tunnels require an absolute tunnelCredentialsFile path",
    );
}

export function normalizeTunnelConfig(input = {}) {
  if (input.enabled === undefined) input.enabled = true;
  if (input.enabled === false) return { enabled: false };
  const tunnel = {
    enabled: true,
    mode: input.mode,
    binary: input.binary || "cloudflared",
  };
  if (tunnel.mode === "token") tunnel.tokenFile = input.tokenFile;
  if (tunnel.mode === "credentials") {
    tunnel.tunnelId = String(input.tunnelId || "").toLowerCase();
    tunnel.credentialsFile = input.credentialsFile;
  }
  validateTunnelConfig(tunnel);
  return tunnel;
}

/** Pure: the cloudflared argv for a validated tunnel config and bound port. */
export function buildTunnelArgs(tunnel, { configFile } = {}) {
  validateTunnelConfig(tunnel);
  if (tunnel.mode === "token")
    return [tunnel.binary, "tunnel", "--no-autoupdate", "run"];
  return [
    tunnel.binary,
    "tunnel",
    "--no-autoupdate",
    "--config",
    configFile,
    "run",
  ];
}

/** Pure: local ingress config for credential tunnels. Order matters; the catch-all is last. */
export function renderIngressYaml(tunnel, { domain, loginHost, port }) {
  validateTunnelConfig(tunnel);
  const service = `http://127.0.0.1:${port}`;
  return [
    `tunnel: ${JSON.stringify(tunnel.tunnelId)}`,
    `credentials-file: ${JSON.stringify(tunnel.credentialsFile)}`,
    "ingress:",
    `  - hostname: ${JSON.stringify(loginHost)}`,
    `    service: ${JSON.stringify(service)}`,
    `  - hostname: ${JSON.stringify(`*.${domain}`)}`,
    `    service: ${JSON.stringify(service)}`,
    "  - service: http_status:404",
    "",
  ].join("\n");
}

async function tunnelToken(tunnel) {
  const token = (await readFile(tunnel.tokenFile, "utf8")).trim();
  if (!token) throw new Error(`Tunnel token file ${tunnel.tokenFile} is empty`);
  return token;
}

/** Stops a tunnel child started by startTunnel, with the same grace as portal processes. */
export async function stopTunnel(handle) {
  if (handle?.stop) await handle.stop();
}

/** Runs cloudflared as a detached child of the daemon and returns a stopper. */
export async function startTunnel(config, { log = () => {} } = {}) {
  const tunnel = config.tunnel;
  validateTunnelConfig(tunnel);
  let configFile;
  if (tunnel.mode === "credentials") {
    configFile = join(config.stateDir, "cloudflared.yml");
    await writeFile(
      configFile,
      renderIngressYaml(tunnel, {
        domain: config.domain,
        loginHost: config.loginHost,
        port: config.port,
      }),
      { mode: 0o600 },
    );
  }
  const args = buildTunnelArgs(tunnel, { configFile });
  const env = { ...process.env };
  if (tunnel.mode === "token") {
    env.TUNNEL_TOKEN = await tunnelToken(tunnel);
  } else {
    delete env.TUNNEL_TOKEN;
  }
  const child = spawn(args[0], args.slice(1), {
    detached: true,
    stdio: ["ignore", "pipe", "pipe"],
    env,
  });
  // Same group-kill discipline as managed portal processes: the daemon's shutdown
  // must take cloudflared down with it, including anything it spawned.
  const signalGroup = (signal) => {
    if (!child.pid) return;
    try {
      process.kill(-child.pid, signal);
    } catch (error) {
      if (error.code !== "ESRCH") throw error;
    }
  };
  const append = (chunk) => log(chunk.toString().trimEnd() + "\n");
  child.stdout.on("data", append);
  child.stderr.on("data", append);
  child.once("error", (error) =>
    log(`cloudflared failed to start: ${error.message}\n`),
  );
  // Fail fast on a bad binary or instant crash so the operator sees it here, not later.
  const firstTick = new Promise((resolve) => child.once("exit", resolve));
  const settled = await Promise.race([
    firstTick,
    delay(500).then(() => "running"),
  ]);
  if (settled !== "running")
    throw new Error(
      `cloudflared exited immediately with code ${settled}; see daemon logs`,
    );
  const stop = async () => {
    if (child.exitCode !== null || child.signalCode) return;
    signalGroup("SIGTERM");
    const exited = new Promise((resolve) => child.once("exit", resolve));
    await Promise.race([exited, delay(1000)]);
    if (child.exitCode === null && !child.signalCode) signalGroup("SIGKILL");
    await exited;
  };
  return {
    child,
    stop,
    status: () => ({
      running: child.exitCode === null && !child.signalCode,
      mode: tunnel.mode,
    }),
  };
}
