import { constants } from "node:fs";
import { lstat, mkdir, open, rename, unlink } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { homedir } from "node:os";
import { isAbsolute, join, parse, resolve } from "node:path";
import { FilesError, origin, requireValue, token } from "./validation.js";

export function sameFile(a, b) {
  return a.dev === b.dev && a.ino === b.ino;
}

async function optionalStat(path) {
  try {
    return await lstat(path);
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}

export async function removeOwned(path, identity) {
  const current = await optionalStat(path);
  if (current && sameFile(current, identity) && !current.isSymbolicLink())
    await unlink(path);
}

// Node has no portable openat API. Refuse symlink components and unsafe ancestors,
// then revalidate the owned directory before mutations. Same-UID/root attackers
// are outside the filesystem permission boundary (see README).
export async function checkDirectory(
  path,
  create = false,
  privateLeaf = false,
) {
  const absolute = resolve(path);
  let current = parse(absolute).root;
  for (const part of absolute
    .slice(current.length)
    .split("/")
    .filter(Boolean)) {
    current = join(current, part);
    if (create) {
      try {
        await mkdir(current, { mode: 0o700 });
      } catch (error) {
        if (error.code !== "EEXIST") throw error;
      }
    }
    const stat = await lstat(current);
    requireValue(
      stat.isDirectory() && !stat.isSymbolicLink(),
      "Directory paths must not contain symlinks.",
    );
    requireValue(
      stat.uid === process.getuid() || stat.uid === 0,
      "Directory has an unsafe owner.",
    );
    const sticky = (stat.mode & 0o1000) !== 0;
    requireValue(
      !(stat.mode & 0o022) || sticky,
      "Directory is writable by other users.",
    );
  }
  const leaf = await lstat(absolute);
  if (privateLeaf)
    requireValue(
      leaf.uid === process.getuid() && (leaf.mode & 0o7777) === 0o700,
      "State directory must be owned by you with mode 0700.",
    );
  return leaf;
}

function privateFile(stat) {
  requireValue(
    stat.isFile() &&
      stat.uid === process.getuid() &&
      (stat.mode & 0o7777) === 0o600 &&
      stat.nlink === 1,
    "Credentials must be a regular, singly linked, owner-only file (0600).",
  );
}

export class State {
  constructor() {
    requireValue(
      ["linux", "darwin"].includes(process.platform),
      "This CLI supports Linux and macOS.",
    );
    const base =
      process.platform === "darwin"
        ? join(homedir(), "Library", "Application Support")
        : process.env.XDG_CONFIG_HOME || join(homedir(), ".config");
    this.path =
      process.env.FILES_STATE_DIR || join(base, "agent-tools", "files");
    requireValue(
      isAbsolute(this.path),
      "State and configuration directories must be absolute paths.",
    );
    this.path = resolve(this.path);
    this.credentials = join(this.path, "credentials.json");
  }

  async prepare(create = false) {
    try {
      this.identity = await checkDirectory(this.path, create, true);
      return true;
    } catch (error) {
      if (!create && error.code === "ENOENT") return false;
      throw error;
    }
  }

  async unchanged() {
    const current = await checkDirectory(this.path, false, true);
    requireValue(
      sameFile(current, this.identity),
      "State directory changed while the command was running.",
    );
  }

  async read() {
    await this.unchanged();
    const stat = await optionalStat(this.credentials);
    if (!stat) return null;
    privateFile(stat);
    const handle = await open(
      this.credentials,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    try {
      const opened = await handle.stat();
      privateFile(opened);
      requireValue(
        sameFile(stat, opened) && opened.size <= 16384,
        "Credentials changed or are too large.",
      );
      const buffer = Buffer.alloc(16385);
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
      requireValue(bytesRead <= 16384, "Credentials are too large.");
      const data = JSON.parse(buffer.subarray(0, bytesRead).toString("utf8"));
      requireValue(
        data && Number.isSafeInteger(data.expiresAt) && data.expiresAt > 0,
        "Invalid credentials; login again.",
      );
      return {
        server: origin(data.server, data.allowHttp === true),
        allowHttp: data.allowHttp === true,
        accessToken: token(data.accessToken),
        expiresAt: data.expiresAt,
        identity: opened,
      };
    } finally {
      await handle.close();
    }
  }

  async locked(action) {
    await this.unchanged();
    const path = join(this.path, ".auth.lock");
    let handle;
    try {
      handle = await open(path, "wx", 0o600);
    } catch (error) {
      if (error.code === "EEXIST")
        throw new FilesError(
          "Another login/logout is running, or a stale .auth.lock needs manual recovery.",
        );
      throw error;
    }
    const identity = await handle.stat();
    try {
      await handle.writeFile(JSON.stringify({ pid: process.pid }));
      return await action();
    } finally {
      await handle.close();
      await this.unchanged();
      await removeOwned(path, identity);
    }
  }

  async save(data, previous, signal) {
    await this.unchanged();
    const path = join(this.path, `.credentials-${randomUUID()}.tmp`);
    const handle = await open(path, "wx", 0o600);
    const identity = await handle.stat();
    try {
      await handle.writeFile(JSON.stringify(data) + "\n");
      await handle.sync();
      await this.verifyPrevious(previous);
      signal.throwIfAborted();
      await rename(path, this.credentials);
    } finally {
      await handle.close();
      await removeOwned(path, identity);
    }
  }

  async verifyPrevious(previous) {
    await this.unchanged();
    const current = await this.read();
    requireValue(
      previous
        ? current &&
            sameFile(current.identity, previous.identity) &&
            current.accessToken === previous.accessToken &&
            current.server === previous.server
        : current === null,
      "Login changed concurrently; refusing to replace or remove it.",
    );
  }

  async clear(previous) {
    await this.verifyPrevious(previous);
    await removeOwned(this.credentials, previous.identity);
  }
}
