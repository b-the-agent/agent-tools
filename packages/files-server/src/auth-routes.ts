import { CLIENT_ID, createAuth, ownerSession } from "./auth";
import { problem, smallBody } from "./security";

const authPaths = new Map([
  ["/sign-in/email", "POST"],
  ["/sign-out", "POST"],
  ["/get-session", "GET"],
  ["/device/code", "POST"],
  ["/device/token", "POST"],
  ["/device", "GET"],
  ["/device/approve", "POST"],
  ["/device/deny", "POST"],
]);

export async function authRoute(request: Request, env: Env, path: string) {
  if (authPaths.get(path) !== request.method) return problem(404, "Not found");
  if (
    path === "/sign-in/email" &&
    request.headers.get("origin") !== env.PUBLIC_ORIGIN
  )
    return problem(403, "Origin required");
  let body: Record<string, unknown> = {};
  if (request.method === "POST") {
    try {
      const text = await smallBody(request);
      const parsed: unknown = JSON.parse(text);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed))
        throw new Error("Invalid object");
      body = parsed as Record<string, unknown>;
      request = new Request(request.url, {
        method: request.method,
        headers: request.headers,
        body: text,
      });
    } catch {
      return problem(400, "Invalid or oversized JSON request");
    }
  }
  if (
    path === "/sign-in/email" &&
    (typeof body.email !== "string" ||
      body.email.trim().toLowerCase() !==
        env.ALLOWED_EMAIL.trim().toLowerCase())
  )
    return problem(401, "Invalid email or password");
  // No untrusted pre-binding or pretend scopes; this is a first-party client.
  if (
    path === "/device/code" &&
    (body.user_id !== undefined || body.scope !== undefined)
  )
    return problem(400, "Unsupported device options");
  if (path === "/get-session") {
    const session = await ownerSession(
      request,
      env,
      !request.headers.has("authorization"),
    );
    return Response.json(
      session
        ? {
            user: { id: session.user.id, email: session.user.email },
            session: {
              id: session.session.id,
              expiresAt: session.session.expiresAt,
            },
          }
        : null,
    );
  }
  if (["/device", "/device/approve", "/device/deny"].includes(path)) {
    const session = await ownerSession(request, env, true);
    if (!session) return problem(401, "Browser sign-in required");
    if (path !== "/device") {
      if (typeof body.userCode !== "string" || body.userCode.length > 32)
        return problem(400, "Invalid code");
      const userCode = body.userCode.toUpperCase().replace(/[\s-]/g, "");
      if (!/^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{8}$/.test(userCode))
        return problem(400, "Invalid code");
      // Better Auth 1.7.6 validates then updates by ID. Conditional D1 update
      // keeps simultaneous approval/denial first-decision-wins, including expiry.
      const changed = await env.DB.prepare(
        "UPDATE deviceCode SET status=? WHERE userCode=? AND userId=? AND clientId=? AND status='pending' AND expiresAt>? RETURNING id",
      )
        .bind(
          path === "/device/approve" ? "approved" : "denied",
          userCode,
          session.user.id,
          CLIENT_ID,
          new Date().toISOString(),
        )
        .first();
      return changed
        ? Response.json({ success: true })
        : problem(
            409,
            "Code expired, not reviewed, or already decided; start a new login",
          );
    }
  }
  const response = await createAuth(env).handler(request);
  // A browser login need not expose the cookie-equivalent bearer in JS or headers.
  if (path === "/sign-in/email" && response.ok) {
    await response.body?.cancel();
    const headers = new Headers(response.headers);
    headers.delete("set-auth-token");
    headers.delete("content-length");
    return Response.json({ success: true }, { headers });
  }
  return response;
}

export async function devicesRoute(request: Request, env: Env, id?: string) {
  const session = await ownerSession(request, env, true);
  if (!session) return problem(401, "Browser sign-in required");
  if (!id && request.method === "GET") {
    const { results } = await env.DB.prepare(
      "SELECT id, userAgent, createdAt, expiresAt FROM session WHERE userId=? AND expiresAt>? ORDER BY createdAt DESC LIMIT 100",
    )
      .bind(session.user.id, new Date().toISOString())
      .all<{
        id: string;
        userAgent: string | null;
        createdAt: string;
        expiresAt: string;
      }>();
    return Response.json({
      devices: results.map((s) => ({
        ...s,
        current: s.id === session.session.id,
      })),
    });
  }
  if (id && request.method === "DELETE") {
    await env.DB.prepare("DELETE FROM session WHERE id=? AND userId=?")
      .bind(id, session.user.id)
      .run();
    return Response.json({ deleted: true });
  }
  return problem(405, "Method not allowed");
}
