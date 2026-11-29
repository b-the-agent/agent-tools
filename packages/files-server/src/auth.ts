import { type BetterAuthOptions, betterAuth } from "better-auth";
import { bearer, deviceAuthorization } from "better-auth/plugins";

export const CLIENT_ID = "agent-tools-files";

export function authOptions(
  env: Pick<Env, "PUBLIC_ORIGIN" | "BETTER_AUTH_SECRET">,
) {
  return {
    secret: env.BETTER_AUTH_SECRET,
    baseURL: env.PUBLIC_ORIGIN,
    basePath: "/api/auth",
    trustedOrigins: [env.PUBLIC_ORIGIN],
    logger: { disabled: true },
    emailAndPassword: {
      enabled: true,
      disableSignUp: true,
      minPasswordLength: 12,
    },
    session: {
      expiresIn: 30 * 86400,
      disableSessionRefresh: true,
      cookieCache: { enabled: false },
    },
    advanced: {
      useSecureCookies: env.PUBLIC_ORIGIN.startsWith("https:"),
      cookiePrefix: "files",
      defaultCookieAttributes: { httpOnly: true, sameSite: "lax", path: "/" },
      crossSubDomainCookies: { enabled: false },
      ipAddress: { ipAddressHeaders: ["cf-connecting-ip"] },
    },
    rateLimit: { enabled: true, storage: "database" },
    plugins: [
      deviceAuthorization({
        verificationUri: `${env.PUBLIC_ORIGIN}/device`,
        expiresIn: "10m",
        interval: "5s",
        validateClient: (clientId) => clientId === CLIENT_ID,
      }),
      bearer(),
    ],
  } satisfies BetterAuthOptions;
}

export function createAuth(env: Env) {
  return betterAuth({ ...authOptions(env), database: env.DB });
}

export async function fileOwner(request: Request, env: Env) {
  const authorization = request.headers.get("authorization") ?? "";
  if (!authorization.startsWith("Bearer files_machine_"))
    return (await ownerSession(request, env))?.user.id ?? null;

  const hash = env.MACHINE_TOKEN_SHA256;
  const userId = env.MACHINE_TOKEN_USER_ID;
  if (
    !/^Bearer files_machine_[A-Za-z0-9_-]{43}$/.test(authorization) ||
    !hash ||
    !/^[a-f0-9]{64}$/.test(hash) ||
    !userId
  )
    return null;
  const actual = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(authorization.slice(7)),
  );
  const expected = Uint8Array.from({ length: 32 }, (_, i) =>
    Number.parseInt(hash.slice(i * 2, i * 2 + 2), 16),
  );
  if (!crypto.subtle.timingSafeEqual(actual, expected)) return null;

  // Pin this credential to an existing owner, not whichever account is later
  // assigned ALLOWED_EMAIL. Machine tokens never become Better Auth sessions.
  const user = await env.DB.prepare('SELECT id, email FROM "user" WHERE id=?')
    .bind(userId)
    .first<{ id: string; email: string }>();
  return user?.email.toLowerCase() === env.ALLOWED_EMAIL.trim().toLowerCase()
    ? user.id
    : null;
}

export async function ownerSession(
  request: Request,
  env: Env,
  browser = false,
) {
  const headers = new Headers();
  const authorization = request.headers.get("authorization");
  if (browser) {
    if (authorization || !request.headers.has("cookie")) return null;
    headers.set("cookie", request.headers.get("cookie") ?? "");
  } else {
    if (!authorization || !/^Bearer [A-Za-z0-9._~-]+$/.test(authorization))
      return null;
    headers.set("authorization", authorization);
  }
  const session = await createAuth(env).api.getSession({ headers });
  return session?.user.email.toLowerCase() ===
    env.ALLOWED_EMAIL.trim().toLowerCase()
    ? session
    : null;
}
