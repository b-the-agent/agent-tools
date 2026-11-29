import { setTimeout as delay } from "node:timers/promises";
import { Client, NetworkError, readJson } from "./http.js";
import { FilesError, requireValue, token } from "./validation.js";

const CLIENT_ID = "agent-tools-files";

function verificationUri(value, server, deviceCode) {
  // Explicitly reject terminal control characters, rather than logging them.
  requireValue(
    typeof value === "string" &&
      value.length <= 4096 &&
      !/[\s\p{Cc}\u202a-\u202e\u2066-\u2069]/u.test(value),
    "Invalid verification URL.",
  );
  const url = new URL(value);
  requireValue(
    url.origin === server && !url.username && !url.password,
    "Verification URL must use the chosen service origin.",
  );
  requireValue(
    !decodeURIComponent(url.href).includes(deviceCode),
    "Verification URL must not disclose the device code.",
  );
  return url.href;
}

export async function login(state, server, allowHttp, signal) {
  return state.locked(async () => {
    const previous = await state.read();
    const client = new Client(server, undefined, signal);
    const started = performance.now();
    const code = await client.request("/api/auth/device/code", {
      method: "POST",
      json: { client_id: CLIENT_ID },
    });
    requireValue(
      code &&
        typeof code.device_code === "string" &&
        code.device_code.length > 0 &&
        code.device_code.length <= 8192,
    );
    requireValue(
      typeof code.user_code === "string" &&
        /^[A-Za-z0-9 -]{1,128}$/.test(code.user_code) &&
        !code.user_code.includes(code.device_code),
    );
    requireValue(
      Number.isSafeInteger(code.expires_in) &&
        code.expires_in > 0 &&
        Number.isSafeInteger(code.interval) &&
        code.interval > 0 &&
        code.interval <= 900,
    );
    const uri = verificationUri(
      code.verification_uri,
      server,
      code.device_code,
    );
    const complete =
      code.verification_uri_complete === undefined
        ? uri
        : verificationUri(
            code.verification_uri_complete,
            server,
            code.device_code,
          );
    const deadline = Math.min(
      started + 15 * 60 * 1000,
      performance.now() + code.expires_in * 1000,
    );
    process.stderr.write(
      `Open this URL in your browser to approve this login:\n${complete}\nCode: ${code.user_code}\nWaiting for approval; press Ctrl-C to cancel.\n`,
    );
    let interval = code.interval * 1000;
    while (performance.now() < deadline) {
      await delay(
        Math.min(interval, Math.max(0, deadline - performance.now())),
        undefined,
        { signal },
      );
      if (performance.now() >= deadline) break;
      let data;
      try {
        data = await client.request(
          "/api/auth/device/token",
          {
            method: "POST",
            json: {
              grant_type: "urn:ietf:params:oauth:grant-type:device_code",
              device_code: code.device_code,
              client_id: CLIENT_ID,
            },
            timeout: Math.min(30000, deadline - performance.now()),
            statuses: [200, 400, 401, 403, 429],
          },
          async (response) => ({
            status: response.status,
            body: await readJson(response),
          }),
        );
      } catch (error) {
        if (!(error instanceof NetworkError)) throw error;
        interval = Math.max(interval, Math.min(interval * 2, 60000));
        continue;
      }
      requireValue(data.body && typeof data.body === "object");
      if (data.status === 200 && data.body.access_token) {
        requireValue(
          performance.now() < deadline,
          "Device approval expired; login again.",
        );
        const accessToken = token(data.body.access_token);
        const expiresAt = Date.now() + data.body.expires_in * 1000;
        requireValue(
          Number.isSafeInteger(data.body.expires_in) &&
            data.body.expires_in > 0 &&
            Number.isSafeInteger(expiresAt),
        );
        await state.save(
          { server, allowHttp, accessToken, expiresAt },
          previous,
          signal,
        );
        return { authenticated: true, server, expiresAt };
      }
      switch (data.body.error) {
        case "authorization_pending":
          break;
        case "slow_down":
          interval += 5000;
          break;
        case "access_denied":
          throw new FilesError("Device approval denied.");
        case "expired_token":
          throw new FilesError("Device approval expired; login again.");
        default:
          throw new FilesError("Device login failed.");
      }
    }
    throw new FilesError("Device approval expired; login again.");
  });
}

export async function status(client, credentials, environmentAuth = false) {
  return client.request(
    environmentAuth ? "/api/status" : "/api/auth/get-session",
    { statuses: [200, 401, 403] },
    async (response) => {
      if (response.status !== 200)
        return { authenticated: false, server: credentials.server };
      const data = await readJson(response);
      if (environmentAuth)
        requireValue(typeof data?.authenticated === "boolean");
      return {
        authenticated: environmentAuth
          ? data?.authenticated === true
          : Boolean(data?.session && data?.user),
        server: credentials.server,
        expiresAt: credentials.expiresAt,
      };
    },
  );
}

export async function logout(state, signal) {
  return state.locked(async () => {
    const credentials = await state.read();
    if (!credentials) return { authenticated: false };
    const client = new Client(
      credentials.server,
      credentials.accessToken,
      signal,
    );
    // Even an expired local credential is sent for explicit remote revocation.
    await client.request(
      "/api/auth/sign-out",
      { method: "POST", json: {}, statuses: [200, 204] },
      async (response) => {
        if (response.status === 204) return;
        requireValue(
          (await readJson(response))?.success === true,
          "Service did not confirm session revocation; saved login retained.",
        );
      },
    );
    await state.clear(credentials);
    return { authenticated: false };
  });
}
