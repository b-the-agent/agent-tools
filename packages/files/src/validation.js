import { isIP } from "node:net";

export class FilesError extends Error {}
export const MAX_SIZE = 50 * 1024 * 1024;
export const UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HASH = /^[0-9a-f]{64}$/;

export function requireValue(condition, message = "Invalid service response.") {
  if (!condition) throw new FilesError(message);
}

export function origin(value, allowHttp = false) {
  requireValue(
    typeof value === "string" && /^https?:\/\/[^/?#\\\s]+\/?$/.test(value),
    "Server must be an HTTPS origin without a path or credentials.",
  );
  const url = new URL(value);
  requireValue(
    !url.username && !url.password,
    "Server credentials in URLs are not allowed.",
  );
  if (url.protocol !== "https:") {
    // Inspect the original host too: URL normalizes octal, hexadecimal and integer IPv4.
    const authority = value.slice(7).replace(/\/$/, "");
    const host = authority.startsWith("[")
      ? authority.slice(1, authority.indexOf("]"))
      : authority.split(":")[0];
    const loopback =
      (isIP(host) === 4 && host.split(".")[0] === "127") ||
      (isIP(host) === 6 && host === "::1");
    requireValue(
      allowHttp === true && loopback,
      "HTTP requires --allow-http and a literal loopback address.",
    );
  }
  return url.origin;
}

export function token(value) {
  requireValue(
    typeof value === "string" &&
      /^[A-Za-z0-9._~+/-]+=*$/.test(value) &&
      value.length <= 8192,
    "Invalid authentication response or credentials.",
  );
  return value;
}

export function retention(value = "24h") {
  const match = /^(\d+)([smhd]?)$/.exec(value);
  const seconds =
    match &&
    Number(match[1]) * ({ s: 1, m: 60, h: 3600, d: 86400 }[match[2]] ?? 1);
  requireValue(
    Number.isSafeInteger(seconds) && seconds >= 60 && seconds <= 2592000,
    "Expiry must be integer seconds (optionally s/m/h/d), from 60s to 30d.",
  );
  return seconds;
}

export function fileMetadata(value, id) {
  requireValue(
    value &&
      UUID.test(value.id) &&
      (!id || value.id.toLowerCase() === id.toLowerCase()),
  );
  requireValue(typeof value.name === "string" && value.name.length <= 4096);
  requireValue(
    Number.isSafeInteger(value.size) &&
      value.size >= 0 &&
      value.size <= MAX_SIZE &&
      HASH.test(value.sha256),
  );
  requireValue(
    Number.isSafeInteger(value.createdAt) &&
      value.createdAt >= 0 &&
      Number.isSafeInteger(value.expiresAt) &&
      value.expiresAt >= value.createdAt,
  );
  // Never echo additional response fields (which may contain session credentials).
  const { name, size, sha256, createdAt, expiresAt } = value;
  return { id: value.id, name, size, sha256, createdAt, expiresAt };
}

export function jsonOutput(value, secrets = []) {
  const serialized = JSON.stringify(value, (_key, item) => {
    if (typeof item !== "string") return item;
    for (const secret of secrets)
      if (secret) item = item.split(secret).join("[redacted]");
    return item;
  });
  // JSON already escapes ASCII controls; also neutralize terminal C1 and bidi controls.
  return serialized.replace(
    /[\u007f-\u009f\u2028-\u202e\u2066-\u2069]/g,
    (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}
