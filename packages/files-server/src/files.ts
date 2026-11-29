import { problem } from "./security";

export const UUID =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const columns = "id, name, size, sha256, createdAt, expiresAt";
interface FileRecord {
  id: string;
  name: string;
  size: number;
  sha256: string;
  createdAt: number;
  expiresAt: number;
}

function filename(value: string | null) {
  const name =
    decodeURIComponent(value ?? "file")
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
      `UPDATE file SET state='ready', createdAt=?, expiresAt=? WHERE id=? AND state='uploading' AND expiresAt>? RETURNING ${columns}`,
    )
      .bind(completed, completed + Number(retention) * 1000, id, completed)
      .first<FileRecord>();
    if (!file) throw new Error("Upload expired or revoked");
    return Response.json({ file }, { status: 201 });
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
  const files = results.slice(0, 100);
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
  if (!content) return Response.json({ file });
  const object = await env.FILES.get(`files/${id}`);
  // A deletion/expiry during the R2 read must not resurrect access.
  if (!object || !(await findFile(env, ownerId, id))) {
    await object?.body.cancel();
    return problem(404, "File unavailable");
  }
  return new Response(object.body, {
    headers: {
      "content-type": "application/octet-stream",
      "content-length": String(object.size),
      "x-file-sha256": file.sha256,
      "content-disposition": `attachment; filename="download"; filename*=UTF-8''${encodeURIComponent(file.name).replace(/['()*]/g, (char) => `%${char.charCodeAt(0).toString(16)}`)}`,
    },
  });
}

export async function deleteFile(env: Env, ownerId: string, id: string) {
  const row = await env.DB.prepare(
    "UPDATE file SET state='deleted', expiresAt=? WHERE id=? AND ownerId=? RETURNING id",
  )
    .bind(Date.now(), id, ownerId)
    .first();
  if (row) await env.FILES.delete(`files/${id}`);
  return Response.json({ deleted: true });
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
