import { problem, smallBody } from "./security";

export const UUID =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const base = "id, name, size, sha256, createdAt, expiresAt";
const columns = `${base}, EXISTS(SELECT 1 FROM share WHERE fileId=file.id) AS public`;
interface FileRecord {
  id: string;
  name: string;
  size: number;
  sha256: string;
  createdAt: number;
  expiresAt: number;
  public?: number | boolean;
}

const shown = (file: FileRecord) => ({ ...file, public: !!file.public });

function filename(value: string | null, encoded = true) {
  const name =
    (encoded ? decodeURIComponent(value ?? "file") : (value ?? "file"))
      .split(/[\\/]/)
      .pop() ?? "file";
  return (
    [...name.replace(/\p{C}/gu, "").trim()].slice(0, 180).join("") || "file"
  );
}

export async function upload(request: Request, env: Env, ownerId: string) {
  const header = request.headers.get("content-length") ?? "";
  if (!/^\d+$/.test(header)) return problem(411, "Content-Length required");
  const size = Number(header);
  if (!Number.isSafeInteger(size) || size > 50 * 1024 * 1024)
    return problem(413, "Maximum file size is 50 MiB");
  const sha256 = request.headers.get("x-file-sha256") ?? "";
  const retention = request.headers.get("x-file-retention-seconds") ?? "86400";
  if (
    !/^[a-f0-9]{64}$/.test(sha256) ||
    !/^\d+$/.test(retention) ||
    Number(retention) < 60 ||
    Number(retention) > 2592000
  ) {
    return problem(400, "Invalid checksum or retention");
  }
  const share = request.headers.get("x-file-public");
  if (share !== null && share !== "1")
    return problem(400, "Invalid public flag");
  let name: string;
  try {
    name = filename(request.headers.get("x-file-name"));
  } catch {
    return problem(400, "Invalid filename encoding");
  }
  const id = crypto.randomUUID();
  const key = `files/${id}`;
  const now = Date.now();
  await env.DB.prepare(
    "INSERT INTO file VALUES (?, ?, ?, ?, ?, 'uploading', ?, ?)",
  )
    .bind(id, ownerId, name, size, sha256, now, now + 300000)
    .run();
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), 300000);
  try {
    const fixed = new FixedLengthStream(size);
    const source = request.body ?? new Response("").body;
    if (!source) throw new Error("Missing body");
    const writes = [
      source.pipeTo(fixed.writable, { signal: abort.signal }),
      env.FILES.put(key, fixed.readable, {
        sha256,
        httpMetadata: { contentType: "application/octet-stream" },
      }),
    ];
    try {
      await Promise.all(writes);
    } catch (error) {
      abort.abort();
      await Promise.allSettled(writes);
      throw error;
    }
    const completed = Date.now();
    const file = await env.DB.prepare(
      `UPDATE file SET state='ready', createdAt=?, expiresAt=? WHERE id=? AND state='uploading' AND expiresAt>? RETURNING ${base}`,
    )
      .bind(completed, completed + Number(retention) * 1000, id, completed)
      .first<FileRecord>();
    if (!file) throw new Error("Upload expired or revoked");
    if (!share) return Response.json({ file: shown(file) }, { status: 201 });
    const url = await createShare(env, file);
    return Response.json(
      { file: { ...file, public: true }, url },
      { status: 201 },
    );
  } catch {
    // Revoke first; even failure to delete R2 bytes cannot make them downloadable.
    await env.DB.prepare(
      "UPDATE file SET state='deleted', expiresAt=? WHERE id=?",
    )
      .bind(Date.now(), id)
      .run();
    await env.FILES.delete(key);
    return problem(
      400,
      "Upload interrupted or integrity check failed; retry with a new upload",
    );
  } finally {
    clearTimeout(timer);
  }
}

// Large files upload in fixed-size parts, each its own request, so no single
// request approaches Cloudflare's body limit. R2 requires equal parts except the last.
export const PART_SIZE = 64 * 1024 * 1024;
const MAX_UPLOAD = 100 * 1024 * 1024 * 1024;
const UPLOAD_WINDOW = 86400000;

interface UploadRecord extends FileRecord {
  uploadId: string;
  partSize: number;
  retention: number;
  public: number;
}

const partCount = (upload: { size: number; partSize: number }) =>
  Math.ceil(upload.size / upload.partSize);

export async function createUpload(
  request: Request,
  env: Env,
  ownerId: string,
) {
  let input: Record<string, unknown>;
  try {
    input = JSON.parse(await smallBody(request));
  } catch {
    return problem(400, "Expected a JSON body");
  }
  const { size, sha256, retentionSeconds = 86400, public: share } = input;
  if (
    !Number.isSafeInteger(size) ||
    (size as number) < 1 ||
    (size as number) > MAX_UPLOAD
  )
    return problem(413, "Size must be 1 byte to 100 GiB");
  if (
    typeof sha256 !== "string" ||
    !/^[a-f0-9]{64}$/.test(sha256) ||
    !Number.isSafeInteger(retentionSeconds) ||
    (retentionSeconds as number) < 60 ||
    (retentionSeconds as number) > 2592000 ||
    (share !== undefined && typeof share !== "boolean")
  )
    return problem(400, "Invalid checksum, retention or public flag");
  const id = crypto.randomUUID();
  const token = randomToken();
  const now = Date.now();
  const expiresAt = now + UPLOAD_WINDOW;
  const multipart = await env.FILES.createMultipartUpload(`files/${id}`, {
    httpMetadata: { contentType: "application/octet-stream" },
  });
  await env.DB.batch([
    env.DB.prepare(
      "INSERT INTO file VALUES (?, ?, ?, ?, ?, 'uploading', ?, ?)",
    ).bind(
      id,
      ownerId,
      filename(typeof input.name === "string" ? input.name : null, false),
      size,
      sha256,
      now,
      expiresAt,
    ),
    env.DB.prepare("INSERT INTO upload VALUES (?, ?, ?, ?, ?, ?, NULL)").bind(
      id,
      await tokenHash(token),
      multipart.uploadId,
      PART_SIZE,
      retentionSeconds,
      share ? 1 : 0,
    ),
  ]);
  return Response.json(
    {
      id,
      uploadUrl: `${env.PUBLIC_ORIGIN}/u/${token}`,
      partSize: PART_SIZE,
      partCount: partCount({ size: size as number, partSize: PART_SIZE }),
      expiresAt,
    },
    { status: 201 },
  );
}

function findUpload(env: Env, hash: string) {
  return env.DB.prepare(
    `SELECT file.id, name, size, sha256, createdAt, expiresAt, uploadId, partSize, retention, upload.public FROM upload JOIN file ON file.id=upload.fileId WHERE tokenHash=? AND state='uploading' AND expiresAt>?`,
  )
    .bind(hash, Date.now())
    .first<UploadRecord>();
}

export async function uploadPart(
  request: Request,
  env: Env,
  token: string,
  partText: string,
) {
  const upload = SHARE.test(token)
    ? await findUpload(env, await tokenHash(token))
    : null;
  if (!upload) return problem(404, "Upload unavailable");
  const part = Number(partText);
  const parts = partCount(upload);
  if (!/^\d+$/.test(partText) || part < 1 || part > parts)
    return problem(400, `Part must be 1 to ${parts}`);
  const length =
    part < parts
      ? upload.partSize
      : upload.size - (parts - 1) * upload.partSize;
  if (request.headers.get("content-length") !== String(length))
    return problem(411, `Part ${part} must have Content-Length ${length}`);
  const fixed = new FixedLengthStream(length);
  const source = request.body ?? new Response("").body;
  if (!source) return problem(400, "Missing body");
  const writes = [
    source.pipeTo(fixed.writable),
    env.FILES.resumeMultipartUpload(
      `files/${upload.id}`,
      upload.uploadId,
    ).uploadPart(part, fixed.readable),
  ] as const;
  const [, written] = await Promise.allSettled(writes);
  if (written.status === "rejected")
    return problem(400, `Part ${part} interrupted; upload it again`);
  await env.DB.prepare(
    "INSERT INTO uploadPart VALUES (?, ?, ?) ON CONFLICT(fileId, part) DO UPDATE SET etag=excluded.etag",
  )
    .bind(upload.id, part, written.value.etag)
    .run();
  return Response.json({ part, size: length });
}

export async function completeUpload(env: Env, token: string) {
  const hash = SHARE.test(token) ? await tokenHash(token) : "";
  const upload = hash ? await findUpload(env, hash) : null;
  if (!upload) return problem(404, "Upload unavailable");
  const key = `files/${upload.id}`;
  const { results } = await env.DB.prepare(
    "SELECT part, etag FROM uploadPart WHERE fileId=? ORDER BY part",
  )
    .bind(upload.id)
    .all<{ part: number; etag: string }>();
  const missing = Array.from(
    { length: partCount(upload) },
    (_, i) => i + 1,
  ).filter((part) => results[part - 1]?.part !== part);
  if (missing.length)
    return problem(
      409,
      `Missing parts: ${missing.slice(0, 20).join(", ")}${missing.length > 20 ? ", …" : ""}`,
    );
  // A short lease keeps concurrent completions apart. The upload row stays until
  // the file is published, so a completion that dies midway can be retried.
  const now = Date.now();
  const leased = await env.DB.prepare(
    "UPDATE upload SET completingAt=? WHERE fileId=? AND (completingAt IS NULL OR completingAt<?) RETURNING fileId",
  )
    .bind(now, upload.id, now - 120000)
    .first();
  if (!leased) return problem(409, "Upload is already completing; retry soon");
  // An earlier attempt may have assembled the object before failing.
  let object: R2Object | null = await env.FILES.head(key);
  if (!object) {
    try {
      object = await env.FILES.resumeMultipartUpload(
        key,
        upload.uploadId,
      ).complete(results.map(({ part, etag }) => ({ partNumber: part, etag })));
    } catch {
      object = await env.FILES.head(key);
    }
  }
  if (!object) {
    await env.DB.prepare("UPDATE upload SET completingAt=NULL WHERE fileId=?")
      .bind(upload.id)
      .run();
    return problem(
      409,
      "Storage refused the parts; re-upload the parts you retried, or all parts, then retry",
    );
  }
  const completed = Date.now();
  const share = upload.public ? await shareStatement(env, upload) : null;
  const [published] = await env.DB.batch([
    env.DB.prepare(
      `UPDATE file SET state='ready', createdAt=?, expiresAt=? WHERE id=? AND state='uploading' AND expiresAt>? AND size=? RETURNING ${base}`,
    ).bind(
      completed,
      completed + upload.retention * 1000,
      upload.id,
      completed,
      object.size,
    ),
    env.DB.prepare("DELETE FROM uploadPart WHERE fileId=?").bind(upload.id),
    env.DB.prepare("DELETE FROM upload WHERE fileId=?").bind(upload.id),
    ...(share ? [share.statement] : []),
  ]);
  const file = (published.results as FileRecord[])[0];
  if (!file) {
    // Expired, deleted or the wrong size: never publish these bytes.
    await env.DB.prepare(
      "UPDATE file SET state='deleted', expiresAt=? WHERE id=?",
    )
      .bind(completed, upload.id)
      .run();
    await env.FILES.delete(key);
    return problem(400, "Upload expired or size mismatch; start a new upload");
  }
  if (!share) return Response.json({ file: shown(file) }, { status: 201 });
  return Response.json(
    { file: { ...file, public: true }, url: share.url },
    { status: 201 },
  );
}

export async function listFiles(
  env: Env,
  ownerId: string,
  cursor: string | null,
) {
  if (cursor && !UUID.test(cursor)) return problem(400, "Invalid cursor");
  const { results } = await env.DB.prepare(
    `SELECT ${columns} FROM file WHERE ownerId=? AND state='ready' AND expiresAt>? AND id>? ORDER BY id LIMIT 101`,
  )
    .bind(ownerId, Date.now(), cursor ?? "")
    .all<FileRecord>();
  const files = results.slice(0, 100).map(shown);
  return Response.json({
    files,
    nextCursor: results.length > 100 ? files[99].id : null,
  });
}

function findFile(env: Env, ownerId: string, id: string) {
  return env.DB.prepare(
    `SELECT ${columns} FROM file WHERE ownerId=? AND id=? AND state='ready' AND expiresAt>?`,
  )
    .bind(ownerId, id, Date.now())
    .first<FileRecord>();
}

export async function readFile(
  env: Env,
  ownerId: string,
  id: string,
  content: boolean,
) {
  const file = await findFile(env, ownerId, id);
  if (!file) return problem(404, "File unavailable");
  if (!content) return Response.json({ file: shown(file) });
  return serve(env, file, () => findFile(env, ownerId, id));
}

async function serve(
  env: Env,
  file: FileRecord,
  recheck: () => Promise<unknown>,
) {
  const object = await env.FILES.get(`files/${file.id}`);
  // A deletion/expiry/unshare during the R2 read must not resurrect access.
  if (!object || !(await recheck())) {
    await object?.body.cancel();
    return problem(404, "File unavailable");
  }
  return new Response(object.body, {
    headers: {
      "content-type": "application/octet-stream",
      "content-length": String(object.size),
      "x-file-sha256": file.sha256,
      "content-disposition": `attachment; filename="${file.name.replace(/[^\w.-]/g, "_").replace(/^[.-]/, "_")}"; filename*=UTF-8''${encodeURIComponent(file.name).replace(/['()*]/g, (char) => `%${char.charCodeAt(0).toString(16)}`)}`,
    },
  });
}

export async function deleteFile(env: Env, ownerId: string, id: string) {
  const row = await env.DB.prepare(
    "UPDATE file SET state='deleted', expiresAt=? WHERE id=? AND ownerId=? RETURNING id",
  )
    .bind(Date.now(), id, ownerId)
    .first();
  if (row) {
    await env.DB.prepare("DELETE FROM share WHERE fileId=?").bind(id).run();
    await env.FILES.delete(`files/${id}`);
  }
  return Response.json({ deleted: true });
}

const SHARE = /^[A-Za-z0-9_-]{43}$/;

async function tokenHash(token: string) {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token),
  );
  return [...new Uint8Array(digest)]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

// A link is a 256-bit bearer capability; only its hash is stored, so a link
// cannot be shown again, only replaced. The trailing name lets curl -O and
// browsers pick a sensible filename; it is ignored when serving.
function randomToken() {
  return btoa(
    String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))),
  )
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

async function shareStatement(env: Env, file: Pick<FileRecord, "id" | "name">) {
  const token = randomToken();
  // URL parsing would collapse a "." or ".." segment into the token path.
  const segment = /^\.{1,2}$/.test(file.name) ? "file" : file.name;
  return {
    statement: env.DB.prepare("INSERT INTO share VALUES (?, ?, ?)").bind(
      await tokenHash(token),
      file.id,
      Date.now(),
    ),
    url: `${env.PUBLIC_ORIGIN}/d/${token}/${encodeURIComponent(segment)}`,
  };
}

async function createShare(env: Env, file: FileRecord) {
  const share = await shareStatement(env, file);
  await share.statement.run();
  return share.url;
}

export async function shareFile(env: Env, ownerId: string, id: string) {
  const file = await findFile(env, ownerId, id);
  if (!file) return problem(404, "File unavailable");
  const url = await createShare(env, file);
  return Response.json({ url, expiresAt: file.expiresAt }, { status: 201 });
}

export async function unshareFile(env: Env, ownerId: string, id: string) {
  await env.DB.prepare(
    "DELETE FROM share WHERE fileId IN (SELECT id FROM file WHERE id=? AND ownerId=?)",
  )
    .bind(id, ownerId)
    .run();
  return Response.json({ unshared: true });
}

export async function publicFile(env: Env, token: string) {
  if (!SHARE.test(token)) return problem(404, "File unavailable");
  const hash = await tokenHash(token);
  const find = () =>
    env.DB.prepare(
      `SELECT ${base} FROM file WHERE state='ready' AND expiresAt>? AND id=(SELECT fileId FROM share WHERE tokenHash=?)`,
    )
      .bind(Date.now(), hash)
      .first<FileRecord>();
  const file = await find();
  if (!file) return problem(404, "File unavailable");
  return serve(env, file, find);
}

export async function sweep(env: Env) {
  const now = Date.now();
  const { results } = await env.DB.prepare(
    "SELECT id FROM file WHERE expiresAt<=? ORDER BY expiresAt LIMIT 100",
  )
    .bind(now)
    .all<{ id: string }>();
  for (const { id } of results) {
    const expired = await env.DB.prepare(
      "UPDATE file SET state='deleted' WHERE id=? AND expiresAt<=? RETURNING id",
    )
      .bind(id, now)
      .first();
    if (!expired) continue;
    const upload = await env.DB.prepare(
      "SELECT uploadId FROM upload WHERE fileId=?",
    )
      .bind(id)
      .first<{ uploadId: string }>();
    // An abandoned multipart upload holds its parts until aborted.
    if (upload)
      await env.FILES.resumeMultipartUpload(`files/${id}`, upload.uploadId)
        .abort()
        .catch(() => {});
    await env.FILES.delete(`files/${id}`);
    // Retain tombstones beyond the upload deadline; reconcile late R2 writes too.
    await env.DB.prepare(
      "DELETE FROM file WHERE id=? AND state='deleted' AND expiresAt<?",
    )
      .bind(id, now - 900000)
      .run();
  }
  const checkpoint = await env.DB.prepare(
    "SELECT value FROM maintenance WHERE name='sweep'",
  ).first<{ value: string }>();
  const page = await env.FILES.list({
    prefix: "files/",
    limit: 100,
    cursor: checkpoint?.value,
  });
  for (const object of page.objects) {
    const row = await env.DB.prepare(
      "SELECT state, expiresAt FROM file WHERE id=?",
    )
      .bind(object.key.slice(6))
      .first<{ state: string; expiresAt: number }>();
    if (
      (row && (row.state === "deleted" || row.expiresAt <= now)) ||
      (!row && object.uploaded.getTime() < now - 900000)
    )
      await env.FILES.delete(object.key);
  }
  if (page.truncated)
    await env.DB.prepare(
      "INSERT INTO maintenance VALUES('sweep',?) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
    )
      .bind(page.cursor)
      .run();
  else await env.DB.prepare("DELETE FROM maintenance WHERE name='sweep'").run();
  for (const table of ["session", "deviceCode", "verification"]) {
    await env.DB.prepare(
      `DELETE FROM "${table}" WHERE id IN (SELECT id FROM "${table}" WHERE expiresAt<? LIMIT 100)`,
    )
      .bind(new Date(now).toISOString())
      .run();
  }
  await env.DB.prepare(
    "DELETE FROM rateLimit WHERE id IN (SELECT id FROM rateLimit WHERE lastRequest<? LIMIT 100)",
  )
    .bind(now - 3600000)
    .run();
}
