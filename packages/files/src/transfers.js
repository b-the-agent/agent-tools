import { constants } from "node:fs";
import { link, lstat, open } from "node:fs/promises";
import { createHash, randomUUID } from "node:crypto";
import { basename, dirname, join, resolve } from "node:path";
import { checkDirectory, removeOwned, sameFile } from "./state.js";
import {
  fileMetadata,
  FilesError,
  localName,
  MAX_SIZE,
  publicUrl,
  requireValue,
} from "./validation.js";

async function* chunks(handle, signal) {
  let position = 0;
  while (true) {
    signal.throwIfAborted();
    const buffer = Buffer.allocUnsafe(64 * 1024);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, position);
    if (!bytesRead) return;
    position += bytesRead;
    yield buffer.subarray(0, bytesRead);
  }
}

async function unchangedUpload(handle, path, original) {
  const current = await handle.stat();
  const named = await lstat(path);
  requireValue(
    sameFile(current, original) &&
      sameFile(named, original) &&
      !named.isSymbolicLink() &&
      current.size === original.size &&
      current.mtimeMs === original.mtimeMs &&
      current.ctimeMs === original.ctimeMs,
    "Upload source changed; no successful upload can be confirmed.",
  );
}

export async function upload(client, path, expires, share, signal) {
  const handle = await open(
    path,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  try {
    const original = await handle.stat();
    requireValue(
      original.isFile(),
      "Upload source must be a regular file, not a symlink or device.",
    );
    requireValue(
      original.size <= MAX_SIZE,
      "File exceeds the v1 limit of 50 MiB.",
    );
    const name = basename(path);
    requireValue(
      name.length > 0 && Buffer.byteLength(name) <= 1024,
      "Upload filename is too long.",
    );
    const hash = createHash("sha256");
    let count = 0;
    for await (const chunk of chunks(handle, signal)) {
      count += chunk.length;
      requireValue(count <= original.size, "Upload source changed size.");
      hash.update(chunk);
    }
    requireValue(count === original.size, "Upload source changed size.");
    const sha256 = hash.digest("hex");
    await unchangedUpload(handle, path, original);
    let complete = original.size === 0;
    async function* body() {
      let sent = 0;
      const sentHash = createHash("sha256");
      for await (const chunk of chunks(handle, signal)) {
        sent += chunk.length;
        requireValue(sent <= original.size, "Upload source changed size.");
        sentHash.update(chunk);
        if (sent === original.size) {
          requireValue(
            sentHash.digest("hex") === sha256,
            "Upload source changed while sending.",
          );
          await unchangedUpload(handle, path, original);
          // Verify before yielding the last bytes: a Content-Length server may
          // respond before fetch resumes the generator after that final yield.
          complete = true;
          yield chunk;
          return;
        }
        yield chunk;
      }
      throw new FilesError("Upload source changed size.");
    }
    const response = await client.request("/api/files", {
      method: "POST",
      body: original.size === 0 ? "" : body(),
      timeout: 300000,
      statuses: [201],
      headers: {
        "content-type": "application/octet-stream",
        "content-length": String(original.size),
        "x-file-name": encodeURIComponent(name),
        "x-file-sha256": sha256,
        "x-file-retention-seconds": String(expires),
        ...(share ? { "x-file-public": "1" } : {}),
      },
    });
    requireValue(
      complete,
      "Service responded before upload integrity could be confirmed.",
    );
    await unchangedUpload(handle, path, original);
    const file = fileMetadata(response?.file);
    requireValue(
      file.sha256 === sha256 && file.size === original.size,
      "Upload response does not match the sent file.",
    );
    if (!share) return { file };
    requireValue(
      response?.url !== undefined,
      `Uploaded ${file.id}, but the service returned no public link; it may not support sharing.`,
    );
    try {
      return { file, url: publicUrl(response.url, client.server) };
    } catch {
      throw new FilesError(
        `Uploaded ${file.id}, but its public link was invalid; run files unshare ${file.id}.`,
      );
    }
  } finally {
    await handle.close();
  }
}

async function writeAll(handle, chunk) {
  let offset = 0;
  while (offset < chunk.length) {
    const { bytesWritten } = await handle.write(
      chunk,
      offset,
      chunk.length - offset,
    );
    requireValue(bytesWritten > 0, "Could not write download.");
    offset += bytesWritten;
  }
}

export async function download(client, id, destination, signal) {
  const metadata = await client.request(`/api/files/${id}`);
  const file = fileMetadata(metadata?.file, id);
  const output = resolve(destination ?? localName(file.name, file.id));
  const parent = dirname(output);
  const parentIdentity = await checkDirectory(parent);
  try {
    await lstat(output);
    throw new FilesError(
      `Output ${destination === undefined ? `${basename(output)} ` : ""}already exists; refusing to overwrite it.`,
    );
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  const temporary = join(parent, `.files-download-${randomUUID()}.tmp`);
  const handle = await open(temporary, "wx", 0o600);
  const identity = await handle.stat();
  try {
    await client.request(
      `/api/files/${id}/content`,
      { timeout: 300000 },
      async (response, requestSignal) => {
        const length = response.headers.get("content-length");
        requireValue(
          length !== null &&
            /^(0|[1-9]\d*)$/.test(length) &&
            Number(length) === file.size,
          "Download length does not match metadata.",
        );
        requireValue(
          response.headers.get("x-file-sha256") === file.sha256,
          "Download checksum header does not match metadata.",
        );
        requireValue(
          !response.headers.get("content-encoding") ||
            response.headers.get("content-encoding") === "identity",
          "Encoded download bodies are not supported.",
        );
        const hash = createHash("sha256");
        let count = 0;
        for await (const chunk of response.body) {
          requestSignal.throwIfAborted();
          count += chunk.length;
          requireValue(count <= file.size, "Download exceeds expected length.");
          hash.update(chunk);
          await writeAll(handle, chunk);
        }
        requireValue(
          count === file.size && hash.digest("hex") === file.sha256,
          "Download failed length or SHA-256 verification.",
        );
      },
    );
    await handle.sync();
    requireValue(
      sameFile(await checkDirectory(parent), parentIdentity) &&
        sameFile(await lstat(temporary), identity),
      "Download destination changed during transfer.",
    );
    requireValue(
      (await handle.stat()).nlink === 1,
      "Download temporary file changed during transfer.",
    );
    signal.throwIfAborted();
    // link is atomic and fails if ANY object already occupies the output name.
    // Never unlink output on errors: it might belong to another caller.
    try {
      await link(temporary, output);
    } catch (error) {
      if (error.code === "EEXIST")
        throw new FilesError(
          "Output already exists; refusing to overwrite it.",
        );
      throw error;
    }
    return { file, output };
  } finally {
    await handle.close();
    await removeOwned(temporary, identity);
  }
}
