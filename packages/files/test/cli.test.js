import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { createServer as createSecureServer } from "node:https";
import {
  chmod,
  link,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readFile,
  readdir,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const cli = fileURLToPath(new URL("../src/cli.js", import.meta.url));
const certificate = new URL("./fixtures/localhost-cert.pem", import.meta.url);
const privateKey = new URL("./fixtures/localhost-key.pem", import.meta.url);
const ID = "1b5b1b96-9572-4fb4-af3a-b08fae1c81c7";
const TOKEN = "synthetic-secret-token";
const DEVICE = "synthetic-device-secret";
const LINK = "L".repeat(43);
const bytes = Buffer.from("hello files\n");
const sha256 = createHash("sha256").update(bytes).digest("hex");
const metadata = {
  id: ID,
  name: "../untrusted.txt",
  size: bytes.length,
  sha256,
  createdAt: 1700000000000,
  expiresAt: 1700086400000,
};

async function fixture(t, handler = () => false, secure = false) {
  const root = await mkdtemp(
    join(await realpath(tmpdir()), "agent-files-test-"),
  );
  const state = join(root, "state");
  const requests = [];
  let origin;
  const listener = async (req, res) => {
    const chunks = [];
    try {
      for await (const chunk of req) chunks.push(chunk);
    } catch {
      return;
    } // A cancelled upload legitimately closes its request stream.
    const body = Buffer.concat(chunks);
    requests.push({
      method: req.method,
      url: req.url,
      headers: req.headers,
      body,
      time: Date.now(),
    });
    const json = (data, status = 200) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(data));
    };
    if (await handler({ req, res, body, json, origin, root, state, requests }))
      return;
    if (req.url === "/api/auth/device/code")
      return json({
        device_code: DEVICE,
        user_code: "TEST-1234",
        verification_uri: `${origin}/device`,
        verification_uri_complete: `${origin}/device?user_code=TEST-1234`,
        interval: 1,
        expires_in: 30,
      });
    if (req.url === "/api/auth/device/token")
      return json({ access_token: TOKEN, expires_in: 3600 });
    if (req.url === "/api/status") return json({ authenticated: true });
    if (req.url === "/api/auth/get-session")
      return json({
        session: { token: TOKEN },
        user: { id: "synthetic-user" },
      });
    if (req.url === "/api/auth/sign-out") return json({ success: true });
    if (req.url.startsWith("/api/files?"))
      return json({ files: [metadata], nextCursor: "next-page" });
    if (req.url === "/api/files" && req.method === "GET")
      return json({ files: [metadata], nextCursor: null });
    if (req.url === "/api/files" && req.method === "POST")
      return json(
        {
          file: {
            ...metadata,
            name: decodeURIComponent(req.headers["x-file-name"]),
            size: body.length,
            sha256: req.headers["x-file-sha256"],
          },
          ...(req.headers["x-file-public"] === "1"
            ? { url: `${origin}/d/${LINK}/a.txt` }
            : {}),
        },
        201,
      );
    if (req.url === `/api/files/${ID}/share` && req.method === "POST")
      return json({ url: `${origin}/d/${LINK}/a.txt`, expiresAt: 5 }, 201);
    if (req.url === `/api/files/${ID}/share` && req.method === "DELETE")
      return json({ unshared: true });
    if (req.url === `/api/files/${ID}` && req.method === "DELETE")
      return json({ deleted: true });
    if (req.url === `/api/files/${ID}`) return json({ file: metadata });
    if (req.url === `/api/files/${ID}/content`) {
      res.writeHead(200, {
        "content-length": bytes.length,
        "x-file-sha256": sha256,
      });
      res.end(bytes);
      return;
    }
    json({ error: "not_found" }, 404);
  };
  const server = secure
    ? createSecureServer(
        { key: await readFile(privateKey), cert: await readFile(certificate) },
        listener,
      )
    : createServer(listener);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `${secure ? "https" : "http"}://127.0.0.1:${server.address().port}`;
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    await rm(root, { recursive: true, force: true });
  });
  function start(args, env = {}) {
    // Deliberately do not inherit HOME, XDG_CONFIG_HOME, FILES_*, proxy or Node options.
    const child = spawn(process.execPath, [cli, ...args], {
      cwd: root,
      env: {
        PATH: process.env.PATH,
        HOME: root,
        FILES_STATE_DIR: state,
        ...(secure ? { NODE_EXTRA_CA_CERTS: fileURLToPath(certificate) } : {}),
        ...env,
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    t.after(() => {
      if (child.exitCode === null && child.signalCode === null)
        child.kill("SIGKILL");
    });
    let stdout = "",
      stderr = "";
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
    });
    const result = new Promise((resolve, reject) => {
      child.once("error", reject);
      child.once("close", (code, signal) =>
        resolve({ code, signal, stdout, stderr }),
      );
    });
    return { child, result };
  }
  async function run(args, env) {
    return start(args, env).result;
  }
  async function seed(overrides = {}) {
    await mkdir(state, { mode: 0o700, recursive: true });
    await writeFile(
      join(state, "credentials.json"),
      JSON.stringify({
        server: origin,
        allowHttp: true,
        accessToken: TOKEN,
        expiresAt: Date.now() + 3600000,
        ...overrides,
      }),
      { mode: 0o600 },
    );
  }
  return { root, state, origin, requests, run, start, seed };
}

function success(result) {
  assert.equal(result.code, 0, result.stderr);
  assert.doesNotMatch(
    result.stdout + result.stderr,
    new RegExp(`${TOKEN}|${DEVICE}|\u001b`),
  );
  return JSON.parse(result.stdout);
}

function failure(result, pattern) {
  assert.notEqual(result.code, 0);
  assert.equal(result.stdout, "");
  assert.doesNotMatch(
    result.stderr,
    new RegExp(`${TOKEN}|${DEVICE}|\u001b|REMOTE-SECRET`),
  );
  if (pattern) assert.match(result.stderr, pattern);
}

test("device login sends the contract, prints manual approval, and saves private state", async (t) => {
  const f = await fixture(t);
  const result = await f.run(["login", "--server", f.origin, "--allow-http"]);
  assert.equal(success(result).authenticated, true);
  assert.match(result.stderr, /TEST-1234/);
  assert.match(result.stderr, /\/device\?user_code=/);
  assert.equal((await lstat(f.state)).mode & 0o777, 0o700);
  assert.equal(
    (await lstat(join(f.state, "credentials.json"))).mode & 0o777,
    0o600,
  );
  const saved = JSON.parse(await readFile(join(f.state, "credentials.json")));
  assert.equal(saved.accessToken, TOKEN);
  assert.equal(saved.server, f.origin);
  assert.deepEqual(JSON.parse(f.requests[0].body), {
    client_id: "agent-tools-files",
  });
  assert.deepEqual(JSON.parse(f.requests[1].body), {
    grant_type: "urn:ietf:params:oauth:grant-type:device_code",
    device_code: DEVICE,
    client_id: "agent-tools-files",
  });
  assert.equal(f.requests[1].headers.origin, f.origin);
  assert.ok(f.requests[1].time - f.requests[0].time >= 900);
});

test("status, list cursor, deletion and logout use only origin-bound bearer authentication", async (t) => {
  const f = await fixture(t);
  await f.seed();
  assert.equal(success(await f.run(["status"])).authenticated, true);
  const listed = success(await f.run(["list", "--cursor", "a&b?c"]));
  assert.equal(listed.nextCursor, "next-page");
  assert.equal(listed.files[0].id, ID);
  assert.equal(success(await f.run(["delete", ID])).deleted, true);
  assert.equal(success(await f.run(["logout"])).authenticated, false);
  await assert.rejects(lstat(join(f.state, "credentials.json")), {
    code: "ENOENT",
  });
  for (const req of f.requests) {
    assert.equal(req.headers.authorization, `Bearer ${TOKEN}`);
    assert.equal(req.headers.origin, f.origin);
  }
  assert.equal(f.requests[1].url, "/api/files?cursor=a%26b%3Fc");
  assert.equal(f.requests.at(-1).method, "POST");
});

test("environment credentials work without login or state and override saved credentials", async (t) => {
  const f = await fixture(t, undefined, true);
  const env = { FILES_TOKEN: TOKEN, FILES_SERVER: f.origin };
  assert.deepEqual(success(await f.run(["status"], env)), {
    authenticated: true,
    server: f.origin,
    expiresAt: null,
  });
  assert.equal(success(await f.run(["list"], env)).files[0].id, ID);
  await assert.rejects(lstat(f.state), { code: "ENOENT" });
  assert.equal(
    success(await f.run(["status"], { ...env, FILES_STATE_DIR: "/" }))
      .authenticated,
    true,
  );
  await f.seed({ accessToken: "old-saved-token", expiresAt: 1 });
  const before = await readFile(join(f.state, "credentials.json"));
  const input = join(f.root, "upload.bin");
  const output = join(f.root, "download.bin");
  await writeFile(input, bytes);
  assert.equal(
    success(await f.run(["upload", input], env)).file.sha256,
    sha256,
  );
  success(await f.run(["download", ID, "--output", output], env));
  assert.deepEqual(await readFile(output), bytes);
  assert.equal(success(await f.run(["delete", ID], env)).deleted, true);
  for (const args of [
    ["logout"],
    ["login", "--server", f.origin, "--allow-http"],
  ])
    failure(await f.run(args, env), /Unset FILES_TOKEN/);
  assert.deepEqual(await readFile(join(f.state, "credentials.json")), before);
  for (const req of f.requests) {
    assert.equal(req.headers.authorization, `Bearer ${TOKEN}`);
    assert.equal(req.headers.origin, f.origin);
    assert.ok(!req.url.startsWith("/api/auth/"));
  }
});

test("partial, empty, malformed and insecure environment auth never falls back to saved login", async (t) => {
  const f = await fixture(t);
  await f.seed();
  const good = {
    FILES_TOKEN: TOKEN,
    FILES_SERVER: "https://files.example.com",
  };
  for (const env of [
    { FILES_TOKEN: TOKEN },
    { FILES_SERVER: f.origin },
    { ...good, FILES_TOKEN: "" },
    { ...good, FILES_SERVER: "" },
    { ...good, FILES_TOKEN: "bad\nheader" },
    { ...good, FILES_SERVER: f.origin },
    { ...good, FILES_SERVER: "http://example.com" },
    { ...good, FILES_SERVER: "https://files.example.com/path" },
    { ...good, FILES_SERVER: "https://user:pass@files.example.com" },
  ])
    failure(await f.run(["list"], env));
  assert.equal(f.requests.length, 0);
});

test("rejected environment tokens report unauthenticated without using saved credentials", async (t) => {
  const f = await fixture(
    t,
    ({ req, json }) => {
      if (req.url !== "/api/status") return false;
      json({ error: `REMOTE-SECRET${TOKEN}` }, 401);
      return true;
    },
    true,
  );
  await f.seed();
  const result = success(
    await f.run(["status"], { FILES_TOKEN: TOKEN, FILES_SERVER: f.origin }),
  );
  assert.deepEqual(result, { authenticated: false, server: f.origin });
  assert.equal(f.requests.length, 1);
});

test("environment status rejects malformed success and redacts reflected tokens", async (t) => {
  const f = await fixture(
    t,
    ({ req, json }) => {
      if (req.url === "/api/status") {
        json({ authenticated: TOKEN });
        return true;
      }
      if (req.url === "/api/files") {
        json({ files: [{ ...metadata, name: TOKEN }], nextCursor: null });
        return true;
      }
      return false;
    },
    true,
  );
  const env = { FILES_TOKEN: TOKEN, FILES_SERVER: f.origin };
  failure(await f.run(["status"], env));
  assert.equal(success(await f.run(["list"], env)).files[0].name, "[redacted]");
});

test("upload streams bytes, stat size, encoded basename, checksum and retention", async (t) => {
  const f = await fixture(t);
  await f.seed();
  const path = join(f.root, "snow 雪 %.txt");
  await writeFile(path, bytes);
  const uploaded = success(await f.run(["upload", path, "--expires", "2h"]));
  assert.equal(uploaded.file.sha256, sha256);
  const req = f.requests[0];
  assert.deepEqual(req.body, bytes);
  assert.equal(req.headers["content-length"], String(bytes.length));
  assert.equal(req.headers["x-file-name"], "snow%20%E9%9B%AA%20%25.txt");
  assert.equal(req.headers["x-file-sha256"], sha256);
  assert.equal(req.headers["x-file-retention-seconds"], "7200");
});

test("download verifies metadata and content before committing a private explicit path", async (t) => {
  const f = await fixture(t);
  await f.seed();
  const output = join(f.root, "chosen.bin");
  const result = success(await f.run(["download", ID, "--output", output]));
  assert.equal(result.file.id, ID);
  assert.deepEqual(await readFile(output), bytes);
  assert.equal((await lstat(output)).mode & 0o777, 0o600);
  assert.deepEqual((await readdir(f.root)).sort(), ["chosen.bin", "state"]);
});

test("download without --output saves the sanitized original name in the current directory", async (t) => {
  const f = await fixture(t);
  await f.seed();
  const first = success(await f.run(["download", ID]));
  assert.equal(first.output, join(f.root, "___untrusted.txt"));
  assert.deepEqual(await readFile(first.output), bytes);
  assert.equal((await lstat(first.output)).mode & 0o777, 0o600);
  failure(await f.run(["download", ID]), /___untrusted\.txt already exists/);
  assert.deepEqual(await readFile(first.output), bytes);
});

test("remote names cannot escape, hide, or overflow the download directory", async () => {
  const { localName } = await import("../src/validation.js");
  const cases = [
    ["report (final).pdf", "report (final).pdf"],
    ["../../etc/passwd", "___.._etc_passwd"],
    ["..", "__"],
    [".git", "_git"],
    ["--help.txt", "__help.txt"],
    ["a\\b\u0000c\u202ed.txt", "a_bcd.txt"],
    ["\u0007 \t", `file-${ID}`],
    [".", "_"],
  ];
  for (const [remote, local] of cases)
    assert.equal(localName(remote, ID), local);
  const long = localName(`${"雪".repeat(180)}.tar.gz`, ID);
  assert.ok(Buffer.byteLength(long) <= 255);
  assert.match(long, /^雪+\.gz$/);
});

test("share, unshare and upload --public return only same-origin public links", async (t) => {
  const f = await fixture(t);
  await f.seed();
  const path = join(f.root, "a.txt");
  await writeFile(path, bytes);
  const link = `${f.origin}/d/${LINK}/a.txt`;
  assert.deepEqual(success(await f.run(["share", ID])), {
    url: link,
    expiresAt: 5,
  });
  assert.deepEqual(success(await f.run(["unshare", ID])), { unshared: true });
  const uploaded = success(await f.run(["upload", path, "--public"]));
  assert.equal(uploaded.url, link);
  assert.equal(f.requests.at(-1).headers["x-file-public"], "1");
  success(await f.run(["upload", path]));
  assert.equal(f.requests.at(-1).headers["x-file-public"], undefined);
  const old = await fixture(t, ({ req, json }) =>
    req.method === "POST"
      ? (json({ file: { ...metadata, name: "a.txt" } }, 201), true)
      : false,
  );
  await old.seed();
  failure(
    await old.run(["upload", path, "--public"]),
    new RegExp(`Uploaded ${ID}, but the service returned no public link`),
  );
  for (const url of [
    `https://evil.example/d/${LINK}/a.txt`,
    `${f.origin}/api/files/${ID}/content`,
    `${f.origin}/d/${LINK}/a.txt?token=x`,
    `${f.origin}/d/short/a.txt`,
  ]) {
    const g = await fixture(t, ({ req, json }) =>
      req.url.endsWith("/share")
        ? (json({ url, expiresAt: 5 }, 201), true)
        : false,
    );
    await g.seed();
    failure(await g.run(["share", ID]), /Invalid service response/);
  }
});

test("invalid origins, options, IDs and retention fail before network activity", async (t) => {
  const f = await fixture(t);
  await f.seed();
  const cases = [
    ["login", "--server", f.origin],
    ["login", "--server", "http://localhost:1234", "--allow-http"],
    ["login", "--server", "http://example.com", "--allow-http"],
    ["login", "--server", "https://user:pass@example.com"],
    ["login", "--server", "https://example.com/path"],
    ["login", "--server", "https://example.com?secret=value"],
    ["login", "--server", "http://2130706433", "--allow-http"],
    ["delete", `${f.origin}/api/files/${ID}`],
    ["download", ID, "--output", ""],
    ["share", "not-a-uuid"],
    ["unshare"],
    ["upload", "x", "--expires", "0h"],
    ["upload", "x", "--expires", "1.5h"],
    ["upload", "x", "--expires", "31d"],
    ["list", "--unknown", "\u001bREMOTE-SECRET"],
  ];
  for (const args of cases) failure(await f.run(args));
  assert.equal(f.requests.length, 0);
});

test("verification URLs cannot send the user to another origin or leak device codes", async (t) => {
  for (const uri of [
    "https://example.com/approve",
    "javascript:alert(1)",
    "LEAK",
  ]) {
    const f = await fixture(t, ({ req, json, origin }) => {
      if (req.url !== "/api/auth/device/code") return false;
      json({
        device_code: DEVICE,
        user_code: "TEST-1234",
        verification_uri: `${origin}/device`,
        verification_uri_complete:
          uri === "LEAK" ? `${origin}/device?code=${DEVICE}` : uri,
        interval: 1,
        expires_in: 10,
      });
      return true;
    });
    await f.seed();
    const before = await readFile(join(f.state, "credentials.json"));
    failure(await f.run(["login", "--server", f.origin, "--allow-http"]));
    assert.deepEqual(await readFile(join(f.state, "credentials.json")), before);
    assert.equal(f.requests.length, 1);
  }
});

test("remote revocation failure preserves the existing login and hides arbitrary bodies", async (t) => {
  const f = await fixture(t, ({ req, json }) => {
    if (req.url !== "/api/auth/sign-out") return false;
    json({ error: `REMOTE-SECRET\u001b ${TOKEN}` }, 500);
    return true;
  });
  await f.seed();
  failure(await f.run(["logout"]));
  assert.equal(
    JSON.parse(await readFile(join(f.state, "credentials.json"))).accessToken,
    TOKEN,
  );
});

test("a 200 sign-out response still must confirm revocation before deleting credentials", async (t) => {
  const f = await fixture(t, ({ req, json }) => {
    if (req.url !== "/api/auth/sign-out") return false;
    json({ success: false, error: `REMOTE-SECRET${TOKEN}` });
    return true;
  });
  await f.seed();
  failure(await f.run(["logout"]), /revocation/);
  assert.equal(
    JSON.parse(await readFile(join(f.state, "credentials.json"))).accessToken,
    TOKEN,
  );
});

test("authenticated redirects are rejected without forwarding credentials", async (t) => {
  const target = await fixture(t);
  const f = await fixture(t, ({ res }) => {
    res.writeHead(302, { location: `${target.origin}/stolen` });
    res.end();
    return true;
  });
  await f.seed();
  failure(await f.run(["list"]));
  assert.equal(target.requests.length, 0);
});

test("unsafe credential paths, permissions and hard links are refused without contacting service", async (t) => {
  for (const kind of [
    "directory-mode",
    "file-mode",
    "file-symlink",
    "directory-symlink",
    "parent-symlink",
    "hard-link",
  ]) {
    const f = await fixture(t);
    await f.seed();
    if (kind === "directory-mode") await chmod(f.state, 0o755);
    if (kind === "file-mode")
      await chmod(join(f.state, "credentials.json"), 0o644);
    if (kind === "file-symlink") {
      await writeFile(join(f.root, "other"), TOKEN, { mode: 0o600 });
      await rm(join(f.state, "credentials.json"));
      await symlink(join(f.root, "other"), join(f.state, "credentials.json"));
    }
    if (kind === "directory-symlink") {
      await rm(f.state, { recursive: true });
      await mkdir(join(f.root, "other"), { mode: 0o700 });
      await symlink(join(f.root, "other"), f.state);
    }
    if (kind === "hard-link")
      await link(join(f.state, "credentials.json"), join(f.root, "linked"));
    let env;
    if (kind === "parent-symlink") {
      await symlink(f.root, join(f.root, "alias"));
      env = { FILES_STATE_DIR: join(f.root, "alias", "state") };
    }
    failure(await f.run(["list"], env));
    assert.equal(f.requests.length, 0);
  }
});

test("bad content cannot commit a download even when its own checksum header agrees", async (t) => {
  const f = await fixture(t, ({ req, res }) => {
    if (!req.url.endsWith("/content")) return false;
    const bad = Buffer.from("wrong files\n");
    res.writeHead(200, {
      "content-length": bad.length,
      "x-file-sha256": createHash("sha256").update(bad).digest("hex"),
    });
    res.end(bad);
    return true;
  });
  await f.seed();
  failure(await f.run(["download", ID, "--output", join(f.root, "result")]));
  assert.deepEqual(await readdir(f.root), ["state"]);
});

test("existing destination files and symlinks are never overwritten or removed", async (t) => {
  const f = await fixture(t);
  await f.seed();
  const output = join(f.root, "result");
  await writeFile(output, "keep");
  failure(await f.run(["download", ID, "--output", output]));
  assert.equal(await readFile(output, "utf8"), "keep");
  await symlink(output, join(f.root, "alias"));
  failure(await f.run(["download", ID, "--output", join(f.root, "alias")]));
  assert.equal((await lstat(join(f.root, "alias"))).isSymbolicLink(), true);
  assert.equal(await readFile(output, "utf8"), "keep");
});

test("an output created during download wins the atomic no-overwrite race", async (t) => {
  const f = await fixture(t, async ({ req, res, root }) => {
    if (!req.url.endsWith("/content")) return false;
    await writeFile(join(root, "result"), "other caller");
    res.writeHead(200, {
      "content-length": bytes.length,
      "x-file-sha256": sha256,
    });
    res.end(bytes);
    return true;
  });
  await f.seed();
  failure(await f.run(["download", ID, "--output", join(f.root, "result")]));
  assert.equal(await readFile(join(f.root, "result"), "utf8"), "other caller");
  assert.deepEqual((await readdir(f.root)).sort(), ["result", "state"]);
});

test("login cancellation leaves existing credentials intact", async (t) => {
  const f = await fixture(t, ({ req, json }) => {
    if (req.url !== "/api/auth/device/token") return false;
    json({ error: "authorization_pending" }, 400);
    return true;
  });
  await f.seed();
  const before = await readFile(join(f.state, "credentials.json"));
  const running = f.start(["login", "--server", f.origin, "--allow-http"]);
  await new Promise((resolve) => {
    running.child.stderr.once("data", resolve);
  });
  running.child.kill("SIGINT");
  failure(await running.result, /cancel/i);
  assert.deepEqual(await readFile(join(f.state, "credentials.json")), before);
  assert.deepEqual(await readdir(f.state), ["credentials.json"]);
});

test(
  "login respects pending and adds five seconds after slow_down",
  { timeout: 18000 },
  async (t) => {
    let polls = 0;
    const f = await fixture(t, ({ req, json }) => {
      if (req.url !== "/api/auth/device/token") return false;
      polls++;
      if (polls > 2) return false;
      json({ error: polls === 1 ? "authorization_pending" : "slow_down" }, 400);
      return true;
    });
    success(await f.run(["login", "--server", f.origin, "--allow-http"]));
    const times = f.requests
      .filter((req) => req.url === "/api/auth/device/token")
      .map((req) => req.time);
    assert.equal(times.length, 3);
    assert.ok(times[1] - times[0] >= 950);
    assert.ok(times[2] - times[1] >= 5950);
  },
);

test("denied, expired and malformed device responses never replace an existing login", async (t) => {
  for (const response of [
    { error: "access_denied" },
    { error: "expired_token" },
    { access_token: TOKEN, expires_in: -1 },
    { error: `REMOTE-SECRET\u001b ${TOKEN}` },
  ]) {
    const f = await fixture(t, ({ req, json }) => {
      if (req.url !== "/api/auth/device/token") return false;
      json(response, response.error ? 400 : 200);
      return true;
    });
    await f.seed();
    const before = await readFile(join(f.state, "credentials.json"));
    failure(await f.run(["login", "--server", f.origin, "--allow-http"]));
    assert.deepEqual(await readFile(join(f.state, "credentials.json")), before);
    assert.deepEqual(await readdir(f.state), ["credentials.json"]);
    assert.equal(f.requests.length, 2);
  }
});

test(
  "polling a stalled service is bounded by device expiry, including body reads",
  { timeout: 10000 },
  async (t) => {
    const f = await fixture(t, ({ req, res, json, origin }) => {
      if (req.url === "/api/auth/device/code") {
        json({
          device_code: DEVICE,
          user_code: "TEST-1234",
          verification_uri: `${origin}/device`,
          interval: 1,
          expires_in: 3,
        });
        return true;
      }
      if (req.url === "/api/auth/device/token") {
        res.writeHead(200, { "content-type": "application/json" });
        res.write('{"access_token":"');
        return true;
      }
      return false;
    });
    const started = Date.now();
    failure(
      await f.run(["login", "--server", f.origin, "--allow-http"]),
      /expired/,
    );
    assert.ok(Date.now() - started < 7000);
    assert.deepEqual(await readdir(f.state), []);
  },
);

test(
  "a transient polling disconnect backs off then completes login",
  { timeout: 10000 },
  async (t) => {
    let polls = 0;
    const f = await fixture(t, ({ req }) => {
      if (req.url !== "/api/auth/device/token" || polls++ > 0) return false;
      req.socket.destroy();
      return true;
    });
    success(await f.run(["login", "--server", f.origin, "--allow-http"]));
    const times = f.requests
      .filter((req) => req.url === "/api/auth/device/token")
      .map((req) => req.time);
    assert.equal(times.length, 2);
    assert.ok(times[1] - times[0] >= 1950);
  },
);

test("a concurrent login cannot supersede an in-progress login or revoke its predecessor", async (t) => {
  const f = await fixture(t);
  await f.seed();
  const first = f.start(["login", "--server", f.origin, "--allow-http"]);
  await new Promise((resolve) => first.child.stderr.once("data", resolve));
  failure(
    await f.run(["login", "--server", f.origin, "--allow-http"]),
    /running|lock/,
  );
  failure(await f.run(["logout"]), /running|lock/);
  success(await first.result);
  assert.deepEqual(
    f.requests.map((req) => req.url),
    ["/api/auth/device/code", "/api/auth/device/token"],
  );
});

test("logout refuses to remove credentials replaced during remote revocation", async (t) => {
  const f = await fixture(t, async ({ req, state, json }) => {
    if (req.url !== "/api/auth/sign-out") return false;
    await writeFile(
      join(state, "replacement"),
      JSON.stringify({
        server: f.origin,
        allowHttp: true,
        accessToken: "replacement-token",
        expiresAt: Date.now() + 3600000,
      }),
      { mode: 0o600 },
    );
    await rename(join(state, "replacement"), join(state, "credentials.json"));
    json({ success: true });
    return true;
  });
  await f.seed();
  failure(await f.run(["logout"]), /concurrent/);
  assert.equal(
    JSON.parse(await readFile(join(f.state, "credentials.json"))).accessToken,
    "replacement-token",
  );
});

test("fresh and revoked status is false without leaking session data", async (t) => {
  const f = await fixture(t, ({ req, json }) => {
    if (req.url !== "/api/auth/get-session") return false;
    json(null);
    return true;
  });
  assert.deepEqual(success(await f.run(["status"])), { authenticated: false });
  assert.deepEqual(success(await f.run(["logout"])), { authenticated: false });
  failure(await f.run(["list"]), /Not logged in/);
  assert.equal(f.requests.length, 0);
  await f.seed();
  assert.equal(success(await f.run(["status"])).authenticated, false);
});

test("zero-byte files and all documented retention units work", async (t) => {
  const f = await fixture(t);
  await f.seed();
  const path = join(f.root, "empty");
  await writeFile(path, "");
  for (const [value, expected] of [
    [undefined, "86400"],
    ["60", "60"],
    ["61s", "61"],
    ["2m", "120"],
    ["30d", "2592000"],
  ]) {
    const args = ["upload", path];
    if (value) args.push("--expires", value);
    assert.equal(success(await f.run(args)).file.size, 0);
    assert.equal(
      f.requests.at(-1).headers["x-file-retention-seconds"],
      expected,
    );
  }
});

test("oversize, nonregular and symlink uploads fail before sending any file", async (t) => {
  const f = await fixture(t);
  await f.seed();
  const path = join(f.root, "large");
  const handle = await open(path, "w");
  await handle.truncate(50 * 1024 * 1024 + 1);
  await handle.close();
  failure(await f.run(["upload", path]), /50 MiB/);
  failure(await f.run(["upload", f.root]), /regular file/);
  await symlink(path, join(f.root, "alias"));
  failure(await f.run(["upload", join(f.root, "alias")]));
  assert.equal(f.requests.length, 0);
});

test("an upload source replaced before the response cannot be reported as successful", async (t) => {
  const f = await fixture(t, async ({ req, root }) => {
    if (req.url !== "/api/files" || req.method !== "POST") return false;
    await writeFile(join(root, "replacement"), "replacement");
    await rename(join(root, "replacement"), join(root, "source"));
    return false;
  });
  await f.seed();
  const path = join(f.root, "source");
  await writeFile(path, bytes);
  // Either the source recheck or unfinished-stream guard can win this race.
  // The public contract is failure without reporting a successful file.
  failure(await f.run(["upload", path]));
  assert.deepEqual(f.requests.at(-1).body, bytes);
  assert.equal(await readFile(path, "utf8"), "replacement");
});

test("download independently hashes bytes even if length and checksum headers look right", async (t) => {
  const f = await fixture(t, ({ req, res }) => {
    if (!req.url.endsWith("/content")) return false;
    res.writeHead(200, {
      "content-length": bytes.length,
      "x-file-sha256": sha256,
    });
    res.end(Buffer.alloc(bytes.length, 88));
    return true;
  });
  await f.seed();
  failure(
    await f.run(["download", ID, "--output", join(f.root, "result")]),
    /verification/,
  );
  assert.deepEqual(await readdir(f.root), ["state"]);
});

test("short, incorrectly sized, headerless and redirected downloads clean up without a result", async (t) => {
  const target = await fixture(t);
  for (const kind of [
    "short",
    "wrong-size",
    "no-length",
    "no-hash",
    "redirect",
  ]) {
    const f = await fixture(t, ({ req, res }) => {
      if (!req.url.endsWith("/content")) return false;
      if (kind === "redirect") {
        res.writeHead(302, { location: `${target.origin}/stolen` });
        res.end();
        return true;
      }
      const headers = {
        "content-length":
          kind === "wrong-size" ? bytes.length + 1 : bytes.length,
        "x-file-sha256": sha256,
      };
      if (kind === "no-length") delete headers["content-length"];
      if (kind === "no-hash") delete headers["x-file-sha256"];
      res.writeHead(200, headers);
      if (kind === "short") {
        res.write(bytes.subarray(0, 3));
        setImmediate(() => res.destroy());
      } else res.end(bytes);
      return true;
    });
    await f.seed();
    failure(await f.run(["download", ID, "--output", join(f.root, "result")]));
    assert.deepEqual(await readdir(f.root), ["state"]);
  }
  assert.equal(target.requests.length, 0);
});

test(
  "download cancellation removes only its temporary file",
  { timeout: 5000 },
  async (t) => {
    let streaming;
    const ready = new Promise((resolve) => {
      streaming = resolve;
    });
    const f = await fixture(t, ({ req, res }) => {
      if (!req.url.endsWith("/content")) return false;
      res.writeHead(200, {
        "content-length": bytes.length,
        "x-file-sha256": sha256,
      });
      res.write(bytes.subarray(0, 1));
      streaming();
      return true;
    });
    await f.seed();
    const running = f.start([
      "download",
      ID,
      "--output",
      join(f.root, "result"),
    ]);
    await ready;
    running.child.kill("SIGTERM");
    const result = await running.result;
    failure(result, /cancel/i);
    assert.equal(result.code, 143);
    assert.deepEqual(await readdir(f.root), ["state"]);
  },
);

test("cleanup never unlinks a replacement occupying the private temp filename", async (t) => {
  let temporary;
  const f = await fixture(t, async ({ req, res, root }) => {
    if (!req.url.endsWith("/content")) return false;
    temporary = (await readdir(root)).find((name) =>
      name.startsWith(".files-download-"),
    );
    assert.ok(temporary);
    await rename(join(root, temporary), join(root, "original-temp"));
    await writeFile(join(root, temporary), "another caller");
    res.writeHead(200, {
      "content-length": bytes.length,
      "x-file-sha256": sha256,
    });
    res.end(bytes);
    return true;
  });
  await f.seed();
  failure(
    await f.run(["download", ID, "--output", join(f.root, "result")]),
    /changed/,
  );
  assert.equal(
    await readFile(join(f.root, temporary), "utf8"),
    "another caller",
  );
  await assert.rejects(lstat(join(f.root, "result")), { code: "ENOENT" });
});

test("malformed metadata, huge responses and terminal controls never leak arbitrary error bodies", async (t) => {
  for (const kind of ["metadata", "huge", "invalid-json", "status"]) {
    const f = await fixture(t, ({ res, json }) => {
      if (kind === "metadata")
        json({ files: [{ ...metadata, size: -1 }], nextCursor: null });
      if (kind === "huge") json({ data: "x".repeat(1024 * 1024 + 1) });
      if (kind === "invalid-json") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(`REMOTE-SECRET\u001b${TOKEN}`);
      }
      if (kind === "status")
        json({ error: `REMOTE-SECRET\u001b${TOKEN}` }, 401);
      return true;
    });
    await f.seed();
    failure(await f.run(["list"]));
    assert.equal(f.requests.length, 1);
  }
  const f = await fixture(t, ({ json }) => {
    json({
      files: [{ ...metadata, name: `\u001b\u009b\u202e${TOKEN}` }],
      nextCursor: null,
      access_token: TOKEN,
    });
    return true;
  });
  await f.seed();
  const result = await f.run(["list"]);
  success(result);
  // eslint-disable-next-line no-control-regex -- asserting terminal escape safety
  assert.doesNotMatch(result.stdout, /[\u001b\u009b\u202e]/u);
});

test("failed local writes do not initiate login or expose filesystem paths in errors", async (t) => {
  const f = await fixture(t);
  const path = join(f.root, "\u001bREMOTE-SECRET");
  await writeFile(path, "not a directory");
  failure(
    await f.run(["login", "--server", f.origin, "--allow-http"], {
      FILES_STATE_DIR: path,
    }),
  );
  assert.equal(f.requests.length, 0);
});

test("filesystem root cannot be used as an owner-only state directory", async (t) => {
  const f = await fixture(t);
  failure(await f.run(["status"], { FILES_STATE_DIR: "/" }), /0700/);
});
