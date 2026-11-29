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
  requireValue(value.public === undefined || typeof value.public === "boolean");
  // Never echo additional response fields (which may contain session credentials).
  const { name, size, sha256, createdAt, expiresAt } = value;
  const file = { id: value.id, name, size, sha256, createdAt, expiresAt };
  return value.public === undefined ? file : { ...file, public: value.public };
}

export function publicUrl(value, server) {
  let url;
  try {
    url = new URL(value);
  } catch {
    throw new FilesError("Invalid service response.");
  }
  requireValue(
    url.origin === server &&
      url.href === value &&
      /^\/d\/[A-Za-z0-9_-]{43}\/[^/]*$/.test(url.pathname) &&
      !url.search &&
      !url.hash,
  );
  return value;
}

// Turn an untrusted remote filename into one entry in the current directory:
// no separators, controls, bidi overrides, leading dots (.., .git, .bashrc) or
// leading dashes (option-like names such as -rf),
// at most 255 UTF-8 bytes, keeping a short extension when truncating.
export function localName(name, id) {
  const cleaned = name
    .replace(/[\p{C}]/gu, "")
    .replace(/[/\\]/g, "_")
    .trim()
    .replace(/^[.-]+/, (prefix) => "_".repeat(prefix.length));
  const extension = /\.[^.]{1,16}$/.exec(cleaned)?.[0] ?? "";
  let stem = [...cleaned.slice(0, cleaned.length - extension.length)];
  while (stem.length && Buffer.byteLength(stem.join("") + extension) > 255)
    stem.pop();
  const result = stem.join("") + extension;
  return result && result !== extension ? result : `file-${id}${extension}`;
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
