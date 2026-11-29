import { FilesError, requireValue } from "./validation.js";

export class NetworkError extends FilesError {}

export class Client {
  constructor(server, accessToken, signal) {
    this.server = server;
    this.accessToken = accessToken;
    this.signal = signal;
  }

  async request(
    path,
    {
      method = "GET",
      json,
      body,
      headers = {},
      timeout = 30000,
      statuses = [200],
    } = {},
    consume = readJson,
  ) {
    // Paths are constructed locally, never obtained from a server or a user URL.
    const url = new URL(path, this.server);
    requireValue(
      url.origin === this.server && path.startsWith("/api/"),
      "Refusing an off-origin request.",
    );
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.max(1, timeout));
    const signal = AbortSignal.any([this.signal, controller.signal]);
    const requestHeaders = {
      ...headers,
      origin: this.server,
      "accept-encoding": "identity",
    };
    if (this.accessToken)
      requestHeaders.authorization = `Bearer ${this.accessToken}`;
    if (json !== undefined) {
      requestHeaders["content-type"] = "application/json";
      body = JSON.stringify(json);
    }
    let response;
    try {
      response = await fetch(url, {
        method,
        headers: requestHeaders,
        body,
        signal,
        redirect: "manual",
        ...(body && typeof body !== "string" ? { duplex: "half" } : {}),
      });
      requireValue(
        response.status < 300 || response.status >= 400,
        "Service redirects are not allowed.",
      );
      requireValue(
        statuses.includes(response.status),
        `Service request failed (HTTP ${response.status}).`,
      );
      return await consume(response, signal);
    } catch (error) {
      if (this.signal.aborted) throw new FilesError("Cancelled.");
      if (controller.signal.aborted)
        throw new NetworkError("Service request timed out.");
      if (error instanceof FilesError) throw error;
      throw new NetworkError(
        "Service request failed; check connectivity and TLS configuration.",
      );
    } finally {
      clearTimeout(timer);
      controller.abort();
      if (response?.body && !response.body.locked)
        await response.body.cancel().catch(() => {});
    }
  }
}

export async function readJson(response) {
  requireValue(
    response.headers.get("content-type")?.split(";")[0].trim() ===
      "application/json",
  );
  let size = 0;
  const chunks = [];
  for await (const chunk of response.body) {
    size += chunk.length;
    requireValue(size <= 1024 * 1024, "Service response is too large.");
    chunks.push(chunk);
  }
  try {
    return JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new FilesError("Invalid JSON service response.");
  }
}
