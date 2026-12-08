import { fileOwner } from "./auth";
import { authRoute, devicesRoute } from "./auth-routes";
import {
  completeUpload,
  createUpload,
  deleteFile,
  listFiles,
  publicFile,
  readFile,
  shareFile,
  sweep,
  UUID,
  unshareFile,
  upload,
  uploadPart,
} from "./files";
import { configured, problem, secured } from "./security";

async function route(request: Request, env: Env) {
  configured(env);
  const url = new URL(request.url);
  if (url.origin !== env.PUBLIC_ORIGIN) return problem(421, "Unexpected host");
  // Public links are opened from other sites (chat, email), so they skip the
  // cross-origin checks below; they never read cookies or bearer tokens.
  const link = /^\/d\/([^/]+)(?:\/[^/]*)?$/.exec(url.pathname);
  if (link && request.method === "GET") return publicFile(env, link[1]);
  const origin = request.headers.get("origin");
  if (
    (origin && origin !== env.PUBLIC_ORIGIN) ||
    request.headers.get("sec-fetch-site") === "cross-site"
  )
    return problem(403, "Cross-origin request denied");
  if (
    request.headers.has("cookie") &&
    !["GET", "HEAD"].includes(request.method) &&
    origin !== env.PUBLIC_ORIGIN
  )
    return problem(403, "Origin required");
  if (url.pathname === "/healthz" && request.method === "GET")
    return Response.json({ ok: true });
  if (url.pathname.startsWith("/api/auth/"))
    return authRoute(request, env, url.pathname.slice(9));
  const devices = /^\/api\/devices(?:\/([A-Za-z0-9-]{1,128}))?$/.exec(
    url.pathname,
  );
  if (devices) return devicesRoute(request, env, devices[1]);
  // Upload URLs are capabilities for one pending upload, so tools such as curl
  // can send parts without holding an account credential.
  const part = /^\/u\/([^/]+)\/([^/]+)$/.exec(url.pathname);
  if (part) {
    if (part[2] === "complete" && request.method === "POST")
      return completeUpload(env, part[1]);
    if (request.method === "PUT")
      return uploadPart(request, env, part[1], part[2]);
    return problem(404, "Not found");
  }
  if (
    (url.pathname === "/api/status" && request.method === "GET") ||
    url.pathname === "/api/files" ||
    url.pathname === "/api/uploads" ||
    url.pathname.startsWith("/api/files/")
  ) {
    const owner = await fileOwner(request, env);
    if (!owner) return problem(401, "Sign in required");
    if (url.pathname === "/api/status")
      return Response.json({ authenticated: true });
    if (url.pathname === "/api/uploads" && request.method === "POST")
      return createUpload(request, env, owner);
    if (url.pathname === "/api/files") {
      if (request.method === "POST") return upload(request, env, owner);
      if (request.method === "GET")
        return listFiles(env, owner, url.searchParams.get("cursor"));
    }
    const match = /^\/api\/files\/([^/]+)(?:\/(content|share))?$/.exec(
      url.pathname,
    );
    if (match && UUID.test(match[1])) {
      const [, id, part] = match;
      if (part === "share") {
        if (request.method === "POST") return shareFile(env, owner, id);
        if (request.method === "DELETE") return unshareFile(env, owner, id);
      } else if (request.method === "GET")
        return readFile(env, owner, id, part === "content");
      else if (request.method === "DELETE" && !part)
        return deleteFile(env, owner, id);
    }
    return problem(404, "Not found");
  }
  if (request.method === "GET") {
    if (["/", "/device"].includes(url.pathname))
      return env.ASSETS.fetch(new Request(`${env.PUBLIC_ORIGIN}/`));
    if (["/style.css", "/app.js"].includes(url.pathname))
      return env.ASSETS.fetch(request);
  }
  return problem(404, "Not found");
}

export default {
  async fetch(request: Request, env: Env) {
    try {
      return secured(await route(request, env));
    } catch {
      console.error(JSON.stringify({ event: "files_request_failed" }));
      return secured(problem(500, "Request failed; retry later"));
    }
  },
  async scheduled(_controller: ScheduledController, env: Env) {
    try {
      await sweep(env);
    } catch {
      console.error(JSON.stringify({ event: "files_cleanup_failed" }));
      throw new Error("File cleanup failed");
    }
  },
} satisfies ExportedHandler<Env>;
