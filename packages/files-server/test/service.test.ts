import { env, exports } from "cloudflare:workers";
import { hashPassword } from "better-auth/crypto";
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import authSchema from "../migrations/0001_auth.sql?raw";
import fileSchema from "../migrations/0002_files.sql?raw";
import shareSchema from "../migrations/0003_shares.sql?raw";
import uploadSchema from "../migrations/0004_uploads.sql?raw";
import { PART_SIZE } from "../src/files";
import worker from "../src/index";

const origin = "https://files.example.com";
const password = "disposable-fixture-password";
const client_id = "agent-tools-files";
const machineToken = `files_machine_${"a".repeat(43)}`;
let passwordHash: string;

beforeAll(async () => {
  for (const schema of [authSchema, fileSchema, shareSchema, uploadSchema]) {
    for (const sql of schema.split(";").filter((value) => value.trim()))
      await env.DB.prepare(sql).run();
  }
  passwordHash = await hashPassword(password);
});

beforeEach(async () => {
  for (const table of [
    "uploadPart",
    "upload",
    "share",
    "file",
    "session",
    "account",
    "user",
    "deviceCode",
    "rateLimit",
    "verification",
    "maintenance",
  ]) {
    await env.DB.prepare(`DELETE FROM "${table}"`).run();
  }
  const objects = await env.FILES.list();
  if (objects.objects.length)
    await env.FILES.delete(objects.objects.map((o) => o.key));
  const now = new Date().toISOString();
  for (const [id, email] of [
    ["owner", "owner@example.com"],
    ["other", "other@example.net"],
  ]) {
    await env.DB.batch([
      env.DB.prepare(
        "INSERT INTO user(id,name,email,emailVerified,createdAt,updatedAt) VALUES(?,?,?,0,?,?)",
      ).bind(id, id, email, now, now),
      env.DB.prepare(
        "INSERT INTO account(id,accountId,providerId,userId,password,createdAt,updatedAt) VALUES(?,?,'credential',?,?,?,?)",
      ).bind(id, id, id, passwordHash, now, now),
    ]);
  }
  vi.stubGlobal("fetch", () => {
    throw new Error("External network forbidden");
  });
});
afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function call(
  path: string,
  body?: unknown,
  headers: Record<string, string> = {},
) {
  return exports.default.fetch(`${origin}${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: {
      origin,
      "content-type": "application/json",
      "cf-connecting-ip": "192.0.2.10",
      ...headers,
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}
async function login() {
  const result = await call("/api/auth/sign-in/email", {
    email: "owner@example.com",
    password,
  });
  expect(result.status).toBe(200);
  expect(result.headers.get("set-cookie")).toContain("HttpOnly");
  return result.headers
    .getSetCookie()
    .map((v) => v.split(";")[0])
    .join("; ");
}
async function device() {
  const result = await call("/api/auth/device/code", { client_id });
  expect(result.status).toBe(200);
  return result.json<{
    device_code: string;
    user_code: string;
    verification_uri: string;
  }>();
}
function poll(device_code: string) {
  return call("/api/auth/device/token", {
    client_id,
    device_code,
    grant_type: "urn:ietf:params:oauth:grant-type:device_code",
  });
}
async function authorize(cookie: string) {
  const code = await device();
  expect(code.verification_uri).toBe(`${origin}/device`);
  expect(
    (
      await call(`/api/auth/device?user_code=${code.user_code}`, undefined, {
        cookie,
      })
    ).status,
  ).toBe(200);
  expect(
    (
      await call(
        "/api/auth/device/approve",
        { userCode: code.user_code },
        { cookie },
      )
    ).status,
  ).toBe(200);
  const result = await poll(code.device_code);
  expect(result.status).toBe(200);
  return (await result.json<{ access_token: string }>()).access_token;
}
const sha256 =
  "a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447";
function upload(token: string, headers = {}, body = "hello world\n") {
  return exports.default.fetch(`${origin}/api/files`, {
    method: "POST",
    headers: {
      authorization: `Bearer ${token}`,
      "content-length": String(body.length),
      "x-file-name": "notes.txt",
      "x-file-sha256": sha256,
      ...headers,
    },
    body,
  });
}

it("requires authentication before listing stored files", async () => {
  const response = await exports.default.fetch(`${origin}/api/files`);
  expect(response.status).toBe(401);
});

it("disables public registration and denies non-allowlisted credentials", async () => {
  expect(
    (
      await exports.default.fetch(`${origin}/api/auth/sign-in/email`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: "owner@example.com", password }),
      })
    ).status,
  ).toBe(403);
  expect(
    (
      await call("/api/auth/sign-up/email", {
        email: "owner@example.com",
        password,
        name: "Intruder",
      })
    ).status,
  ).toBe(404);
  expect(
    (
      await call("/api/auth/sign-in/email", {
        email: "other@example.net",
        password,
      })
    ).status,
  ).toBe(401);
  expect(
    (
      await call("/api/auth/sign-in/email", {
        email: "owner@example.com",
        password: "wrong password",
      })
    ).status,
  ).toBe(401);
  expect(
    (await call("/api/auth/device/code", { client_id: "unknown-client" }))
      .status,
  ).toBe(400);
  await login();
});

it("rejects a persisted session belonging to a non-allowlisted user", async () => {
  const now = new Date().toISOString();
  await env.DB.prepare(
    "INSERT INTO session(id,expiresAt,token,createdAt,updatedAt,userId) VALUES('other-session',?,'other-session-token',?,?,'other')",
  )
    .bind(new Date(Date.now() + 86400000).toISOString(), now, now)
    .run();
  const headers = { authorization: "Bearer other-session-token" };
  expect((await call("/api/files", undefined, headers)).status).toBe(401);
  expect(
    await (await call("/api/auth/get-session", undefined, headers)).json(),
  ).toBeNull();
});

it("requires browser approval, exchanges a device code once, and revokes its session", async () => {
  const cookie = await login();
  const code = await device();
  expect((await poll(code.device_code)).status).toBe(400);
  expect(
    (await call("/api/auth/device/approve", { userCode: code.user_code }))
      .status,
  ).toBe(401);
  const token = await authorize(cookie);
  const listed = await call("/api/files", undefined, {
    authorization: `Bearer ${token}`,
  });
  expect(listed.status).toBe(200);
  expect(await listed.json()).toEqual({ files: [], nextCursor: null });
  expect((await call("/api/files", undefined, { cookie })).status).toBe(401);
  const sessions = await call("/api/devices", undefined, { cookie });
  const text = await sessions.text();
  expect(text).not.toContain(token);
  const session = JSON.parse(text).devices.find(
    (s: { current: boolean }) => !s.current,
  );
  expect(session).toBeDefined();
  expect(
    (
      await exports.default.fetch(`${origin}/api/devices/${session.id}`, {
        method: "DELETE",
        headers: { origin, cookie },
      })
    ).status,
  ).toBe(200);
  expect(
    (await call("/api/files", undefined, { authorization: `Bearer ${token}` }))
      .status,
  ).toBe(401);
});

it("enforces deny and expiry, with a first-decision-wins approval transition", async () => {
  const cookie = await login();
  const code = await device();
  await call(`/api/auth/device?user_code=${code.user_code}`, undefined, {
    cookie,
  });
  const outcomes = await Promise.all([
    call("/api/auth/device/deny", { userCode: code.user_code }, { cookie }),
    call("/api/auth/device/approve", { userCode: code.user_code }, { cookie }),
  ]);
  expect(outcomes.map((r) => r.status).sort()).toEqual([200, 409]);
  const tokenResponse = await poll(code.device_code);
  expect(tokenResponse.status).toBe(outcomes[0].status === 200 ? 400 : 200);
  expect((await poll(code.device_code)).status).not.toBe(200);
  const expired = await device();
  await env.DB.prepare("UPDATE deviceCode SET expiresAt=? WHERE deviceCode=?")
    .bind(new Date(0).toISOString(), expired.device_code)
    .run();
  expect((await poll(expired.device_code)).status).toBe(400);
});

it.each(["session", "machine"])(
  "round-trips verified bytes with %s authentication and deletes them",
  async (kind) => {
    const token =
      kind === "machine" ? machineToken : await authorize(await login());
    const safeName = `${"n".repeat(179)}🌙`;
    const result = await upload(token, {
      "x-file-name": encodeURIComponent(`../../${safeName}\r\n.txt`),
    });
    expect(result.status).toBe(201);
    const { file } = await result.json<{
      file: { id: string; name: string; sha256: string; size: number };
    }>();
    expect(file).toMatchObject({ name: safeName, sha256, size: 12 });
    const headers = { authorization: `Bearer ${token}` };
    const read = await exports.default.fetch(
      `${origin}/api/files/${file.id}/content`,
      { headers },
    );
    expect(read.status).toBe(200);
    expect(read.headers.get("content-disposition")).toContain("attachment;");
    expect(read.headers.get("x-file-sha256")).toBe(sha256);
    expect(new TextDecoder().decode(await read.arrayBuffer())).toBe(
      "hello world\n",
    );
    expect(
      (await exports.default.fetch(`${origin}/api/files/${file.id}/content`))
        .status,
    ).toBe(401);
    expect(
      (
        await exports.default.fetch(`${origin}/api/files/${file.id}`, {
          method: "DELETE",
          headers,
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await exports.default.fetch(`${origin}/api/files/${file.id}/content`, {
          headers,
        })
      ).status,
    ).toBe(404);
    expect((await env.FILES.list({ prefix: "files/" })).objects).toHaveLength(
      0,
    );
  },
);

it("machine authentication fails closed after revocation, rotation, or owner changes", async () => {
  const headers = { authorization: `Bearer ${machineToken}` };
  const request = () => new Request(`${origin}/api/status`, { headers });
  const sessionToken = await authorize(await login());
  expect(await (await worker.fetch(request(), env)).json()).toEqual({
    authenticated: true,
  });
  const changes = [
    { MACHINE_TOKEN_SHA256: undefined },
    { MACHINE_TOKEN_SHA256: "" },
    { MACHINE_TOKEN_SHA256: "0".repeat(64) },
    { MACHINE_TOKEN_SHA256: "invalid" },
    { MACHINE_TOKEN_USER_ID: undefined },
    { MACHINE_TOKEN_USER_ID: "" },
    { MACHINE_TOKEN_USER_ID: "missing" },
    { MACHINE_TOKEN_USER_ID: "other" },
    { ALLOWED_EMAIL: "other@example.net" },
  ];
  for (const change of changes) {
    expect((await worker.fetch(request(), { ...env, ...change })).status).toBe(
      401,
    );
    expect(
      (
        await worker.fetch(new Request(`${origin}/api/files`, { headers }), {
          ...env,
          ...change,
        })
      ).status,
    ).toBe(401);
    if (!("ALLOWED_EMAIL" in change))
      expect(
        (
          await worker.fetch(
            new Request(`${origin}/api/status`, {
              headers: { authorization: `Bearer ${sessionToken}` },
            }),
            { ...env, ...change },
          )
        ).status,
      ).toBe(200);
  }
  for (const credential of [
    machineToken.slice(0, -1),
    `${machineToken}a`,
    `files_machine_${"b".repeat(43)}`,
    "6ec8ca19c404580f3d691cbb9503766e92021180bb8a5051a72c4ef976721abe",
  ]) {
    expect(
      (
        await call("/api/status", undefined, {
          authorization: `Bearer ${credential}`,
        })
      ).status,
    ).toBe(401);
  }
  expect((await call(`/api/status?token=${machineToken}`)).status).toBe(401);
  const rotatedToken = `files_machine_${"b".repeat(43)}`;
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(rotatedToken),
  );
  const rotatedEnv = {
    ...env,
    MACHINE_TOKEN_SHA256: Array.from(new Uint8Array(digest), (byte) =>
      byte.toString(16).padStart(2, "0"),
    ).join(""),
  };
  expect((await worker.fetch(request(), rotatedEnv)).status).toBe(401);
  expect(
    (
      await worker.fetch(
        new Request(`${origin}/api/status`, {
          headers: { authorization: `Bearer ${rotatedToken}` },
        }),
        rotatedEnv,
      )
    ).status,
  ).toBe(200);
  await env.DB.prepare("UPDATE user SET email=? WHERE id='owner'")
    .bind("changed@example.com")
    .run();
  expect((await worker.fetch(request(), env)).status).toBe(401);
  await env.DB.prepare("DELETE FROM user WHERE id='owner'").run();
  expect((await worker.fetch(request(), env)).status).toBe(401);
  await env.DB.prepare("UPDATE user SET email=? WHERE id='other'")
    .bind("owner@example.com")
    .run();
  expect((await worker.fetch(request(), env)).status).toBe(401);
});

it("machine access cannot list, read or delete another owner's files", async () => {
  const { file } = await (await upload(machineToken)).json<{
    file: { id: string };
  }>();
  await env.DB.prepare("UPDATE file SET ownerId='other' WHERE id=?")
    .bind(file.id)
    .run();
  const headers = { authorization: `Bearer ${machineToken}` };
  expect(await (await call("/api/files", undefined, headers)).json()).toEqual({
    files: [],
    nextCursor: null,
  });
  for (const suffix of ["", "/content"])
    expect(
      (await call(`/api/files/${file.id}${suffix}`, undefined, headers)).status,
    ).toBe(404);
  await exports.default.fetch(`${origin}/api/files/${file.id}`, {
    method: "DELETE",
    headers,
  });
  const otherOwner = await worker.fetch(
    new Request(`${origin}/api/files/${file.id}/content`, { headers }),
    {
      ...env,
      MACHINE_TOKEN_USER_ID: "other",
      ALLOWED_EMAIL: "other@example.net",
    },
  );
  expect(otherOwner.status).toBe(200);
  expect(await otherOwner.text()).toBe("hello world\n");
});

it("machine credentials cannot approve devices, expose sessions, or inherit browser authority", async () => {
  const cookie = await login();
  const code = await device();
  const headers = { authorization: `Bearer ${machineToken}`, cookie };
  expect((await call("/api/devices", undefined, headers)).status).toBe(401);
  expect(
    (
      await call(
        "/api/auth/device/approve",
        { userCode: code.user_code },
        headers,
      )
    ).status,
  ).toBe(401);
  expect(
    await (await call("/api/auth/get-session", undefined, headers)).json(),
  ).toBeNull();
  expect((await call("/api/status", undefined, { cookie })).status).toBe(401);
  expect(
    (
      await call("/api/status", undefined, {
        ...headers,
        origin: "https://other.example.com",
      })
    ).status,
  ).toBe(403);
  const token = await authorize(cookie);
  const sessionHeaders = { authorization: `Bearer ${token}` };
  await call("/api/auth/sign-out", {}, headers);
  expect((await call("/api/status", undefined, headers)).status).toBe(200);
  const response = await worker.fetch(
    new Request(`${origin}/api/status`, { headers: sessionHeaders }),
    { ...env, MACHINE_TOKEN_SHA256: undefined },
  );
  expect(await response.json()).toEqual({ authenticated: true });
  expect(
    await (
      await call("/api/auth/get-session", undefined, sessionHeaders)
    ).json(),
  ).not.toBeNull();
});

it("rejects checksum mismatches and oversized uploads without publishing files", async () => {
  const token = await authorize(await login());
  expect((await upload(token, { "content-length": "13" })).status).toBe(400);
  expect(
    (await upload(token, { "x-file-sha256": "0".repeat(64) })).status,
  ).toBe(400);
  expect(
    (await upload(token, { "content-length": String(50 * 1024 * 1024 + 1) }))
      .status,
  ).toBe(413);
  expect(
    (await upload(token, { "x-file-retention-seconds": "59" })).status,
  ).toBe(400);
  expect(
    await (
      await call("/api/files", undefined, { authorization: `Bearer ${token}` })
    ).json(),
  ).toEqual({ files: [], nextCursor: null });
});

it("cleans expired bytes without deleting live or empty files", async () => {
  const token = await authorize(await login());
  const expired = await (
    await upload(token, { "x-file-retention-seconds": "60" })
  ).json<{ file: { id: string; expiresAt: number } }>();
  const empty = await upload(
    token,
    {
      "x-file-sha256":
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "x-file-retention-seconds": "3600",
    },
    "",
  );
  expect(empty.status).toBe(201);
  const live = await empty.json<{ file: { id: string } }>();
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(expired.file.expiresAt);
  await worker.scheduled({} as ScheduledController, env);
  const headers = { authorization: `Bearer ${token}` };
  const content = await exports.default.fetch(
    `${origin}/api/files/${live.file.id}/content`,
    { headers },
  );
  expect(content.status).toBe(200);
  expect((await content.arrayBuffer()).byteLength).toBe(0);
  expect(await env.FILES.head(`files/${expired.file.id}`)).toBeNull();
  expect(await env.FILES.head(`files/${live.file.id}`)).not.toBeNull();
  expect(
    (
      await exports.default.fetch(
        `${origin}/api/files/${expired.file.id}/content`,
        { headers },
      )
    ).status,
  ).toBe(404);
  expect((await call("/api/auth/sign-out", {}, headers)).status).toBe(200);
  expect((await call("/api/files", undefined, headers)).status).toBe(401);
});

it("denies expired files at the boundary and refuses cross-origin mutations", async () => {
  const token = await authorize(await login());
  const result = await upload(token, { "x-file-retention-seconds": "60" });
  const { file } = await result.json<{
    file: { id: string; expiresAt: number };
  }>();
  const headers = { authorization: `Bearer ${token}` };
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(file.expiresAt - 1);
  expect(
    (await exports.default.fetch(`${origin}/api/files/${file.id}`, { headers }))
      .status,
  ).toBe(200);
  vi.setSystemTime(file.expiresAt);
  expect(
    (
      await exports.default.fetch(`${origin}/api/files/${file.id}/content`, {
        headers,
      })
    ).status,
  ).toBe(404);
  expect(
    (
      await call(
        "/api/auth/sign-out",
        {},
        { ...headers, origin: "https://evil.example.org" },
      )
    ).status,
  ).toBe(403);
  expect(
    (await exports.default.fetch("https://evil.example.org/healthz")).status,
  ).toBe(421);
});

it("public links download without credentials until unshared, deleted or expired", async () => {
  const token = await authorize(await login());
  const headers = { authorization: `Bearer ${token}` };
  const open = (url: string) =>
    exports.default.fetch(url, {
      headers: {
        "sec-fetch-site": "cross-site",
        origin: "https://chat.example",
      },
    });
  const created = await upload(token, {
    "x-file-name": encodeURIComponent("report (final).txt"),
    "x-file-public": "1",
    "x-file-retention-seconds": "60",
  });
  expect(created.status).toBe(201);
  const { file, url } = await created.json<{
    file: { id: string; expiresAt: number; public: boolean };
    url: string;
  }>();
  expect(file.public).toBe(true);
  expect(url).toMatch(
    /^https:\/\/files\.example\.com\/d\/[A-Za-z0-9_-]{43}\/report%20\(final\)\.txt$/,
  );
  const response = await open(url);
  expect(response.status).toBe(200);
  expect(response.headers.get("content-disposition")).toBe(
    `attachment; filename="report__final_.txt"; filename*=UTF-8''report%20%28final%29.txt`,
  );
  expect(response.headers.get("content-type")).toBe("application/octet-stream");
  expect(await response.text()).toBe("hello world\n");
  // The trailing name is cosmetic; only the token selects the file.
  expect((await open(url.replace(/[^/]+$/, "other.bin"))).status).toBe(200);
  expect((await open(url.replace(/\/d\/./, "/d/A"))).status).toBe(404);

  const listed = await (await call("/api/files", undefined, headers)).json<{
    files: { public: boolean }[];
  }>();
  expect(listed.files.map((item) => item.public)).toEqual([true]);
  const second = await call(`/api/files/${file.id}/share`, {}, headers);
  expect(second.status).toBe(201);
  const extra = await second.json<{ url: string; expiresAt: number }>();
  expect(extra.expiresAt).toBe(file.expiresAt);
  expect(extra.url).not.toBe(url);
  expect((await open(url)).status).toBe(200);

  const otherToken = `files_machine_${"a".repeat(43)}`;
  const foreign = await worker.fetch(
    new Request(`${origin}/api/files/${file.id}/share`, {
      method: "POST",
      headers: { origin, authorization: `Bearer ${otherToken}` },
    }),
    {
      ...env,
      MACHINE_TOKEN_USER_ID: "other",
      ALLOWED_EMAIL: "other@example.net",
    },
  );
  expect(foreign.status).toBe(404);

  const unshared = await exports.default.fetch(
    `${origin}/api/files/${file.id}/share`,
    { method: "DELETE", headers: { ...headers, origin } },
  );
  expect(await unshared.json()).toEqual({ unshared: true });
  expect((await open(url)).status).toBe(404);
  expect((await open(extra.url)).status).toBe(404);
  expect((await call(`/api/files/${file.id}`, undefined, headers)).status).toBe(
    200,
  );

  const again = await (
    await call(`/api/files/${file.id}/share`, {}, headers)
  ).json<{ url: string }>();
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(file.expiresAt - 1);
  expect((await open(again.url)).status).toBe(200);
  vi.setSystemTime(file.expiresAt);
  expect((await open(again.url)).status).toBe(404);
  vi.setSystemTime(file.expiresAt + 900001);
  await worker.scheduled({} as ScheduledController, env);
  expect(
    await env.DB.prepare("SELECT COUNT(*) AS n FROM share").first("n"),
  ).toBe(0);
  vi.useRealTimers();

  const kept = await (await upload(token, { "x-file-public": "1" })).json<{
    file: { id: string };
    url: string;
  }>();
  expect((await upload(token, { "x-file-public": "yes" })).status).toBe(400);
  const dots = await (
    await upload(token, { "x-file-name": "..", "x-file-public": "1" })
  ).json<{ url: string }>();
  expect(dots.url).toMatch(/\/d\/[A-Za-z0-9_-]{43}\/file$/);
  const hidden = await open(dots.url);
  expect(hidden.status).toBe(200);
  expect(hidden.headers.get("content-disposition")).toMatch(
    /^attachment; filename="_\."; /,
  );
  await exports.default.fetch(`${origin}/api/files/${kept.file.id}`, {
    method: "DELETE",
    headers: { ...headers, origin },
  });
  expect((await open(kept.url)).status).toBe(404);
});

it("uploads large files in parts through a capability URL and publishes a public link", async () => {
  const headers = { authorization: `Bearer ${machineToken}` };
  const bytes = new Uint8Array(PART_SIZE + 5).map((_, i) => i % 251);
  const digest = [
    ...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
  ]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const start = (body: unknown, auth: Record<string, string> = headers) =>
    call("/api/uploads", body, auth);
  expect((await start({ size: bytes.length, sha256: digest }, {})).status).toBe(
    401,
  );
  expect((await start({ size: bytes.length, sha256: "x" })).status).toBe(400);
  expect((await start({ size: 0, sha256: digest })).status).toBe(413);

  const created = await start({
    name: "dir/big build.bin",
    size: bytes.length,
    sha256: digest,
    public: true,
  });
  expect(created.status).toBe(201);
  const upload = await created.json<{
    id: string;
    uploadUrl: string;
    partSize: number;
    partCount: number;
  }>();
  expect(upload).toMatchObject({ partSize: PART_SIZE, partCount: 2 });
  expect(upload.uploadUrl).toMatch(
    /^https:\/\/files\.example\.com\/u\/[A-Za-z0-9_-]{43}$/,
  );
  const put = (part: number | string, body: Uint8Array) =>
    exports.default.fetch(`${upload.uploadUrl}/${part}`, {
      method: "PUT",
      headers: { "content-length": String(body.length) },
      body,
    });
  const complete = (url = upload.uploadUrl) =>
    exports.default.fetch(`${url}/complete`, { method: "POST" });

  expect(await (await complete()).json()).toEqual({
    error: "Missing parts: 1, 2",
  });
  expect((await put(2, bytes.subarray(0, 6))).status).toBe(411);
  expect((await put(3, bytes.subarray(0, 5))).status).toBe(400);
  expect((await put(2, bytes.subarray(PART_SIZE))).status).toBe(200);
  expect((await complete()).status).toBe(409);
  expect((await put(1, bytes.subarray(0, PART_SIZE))).status).toBe(200);
  expect(
    (
      await complete(
        upload.uploadUrl.replace(
          /u\/(.)/,
          (_, c) => `u/${c === "A" ? "B" : "A"}`,
        ),
      )
    ).status,
  ).toBe(404);

  const done = await complete();
  expect(done.status).toBe(201);
  const { file, url } = await done.json<{
    file: { id: string; name: string; size: number; public: boolean };
    url: string;
  }>();
  expect(file).toMatchObject({
    id: upload.id,
    name: "big build.bin",
    size: bytes.length,
    public: true,
  });
  const download = await exports.default.fetch(url);
  expect(download.status).toBe(200);
  expect(download.headers.get("x-file-sha256")).toBe(digest);
  const received = new Uint8Array(await download.arrayBuffer());
  expect(received.length).toBe(bytes.length);
  expect(received[PART_SIZE + 4]).toBe((PART_SIZE + 4) % 251);
  // The capability ends with the upload.
  expect((await put(1, bytes.subarray(0, PART_SIZE))).status).toBe(404);
  expect((await complete()).status).toBe(404);

  // A completion that died after R2 assembled the object can be retried.
  const interrupted = await (await start({ size: 10, sha256: digest })).json<{
    id: string;
    uploadUrl: string;
  }>();
  const sent = await exports.default.fetch(`${interrupted.uploadUrl}/1`, {
    method: "PUT",
    headers: { "content-length": "10" },
    body: bytes.subarray(0, 10),
  });
  expect(sent.status).toBe(200);
  const pending = await env.DB.prepare(
    "SELECT uploadId, etag FROM upload JOIN uploadPart USING (fileId) WHERE fileId=?",
  )
    .bind(interrupted.id)
    .first<{ uploadId: string; etag: string }>();
  await env.FILES.resumeMultipartUpload(
    `files/${interrupted.id}`,
    pending?.uploadId ?? "",
  ).complete([{ partNumber: 1, etag: pending?.etag ?? "" }]);
  const retried = await complete(interrupted.uploadUrl);
  expect(retried.status).toBe(201);
  expect((await retried.json<{ file: { size: number } }>()).file.size).toBe(10);

  const abandoned = await (
    await start({ size: 10, sha256: digest, retentionSeconds: 60 })
  ).json<{ id: string; uploadUrl: string; expiresAt: number }>();
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(abandoned.expiresAt);
  expect((await put(1, bytes.subarray(0, 10))).status).toBe(404);
  await worker.scheduled({} as ScheduledController, env);
  expect(
    await env.DB.prepare("SELECT state FROM file WHERE id=?")
      .bind(abandoned.id)
      .first("state"),
  ).toBe("deleted");
});
