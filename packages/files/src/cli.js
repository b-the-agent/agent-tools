#!/usr/bin/env node
import { parseArgs } from "node:util";
import { login, logout, status } from "./auth.js";
import { Client } from "./http.js";
import { State } from "./state.js";
import { download, upload } from "./transfers.js";
import {
  fileMetadata,
  FilesError,
  jsonOutput,
  origin,
  publicUrl,
  requireValue,
  retention,
  token,
  UUID,
} from "./validation.js";

const help = `files login --server ORIGIN [--allow-http]
files status
files upload PATH [--expires 24h] [--public]
files download ID [--output PATH]
files list [--cursor CURSOR]
files share ID
files unshare ID
files delete ID
files logout

Node >=22.12; macOS/Linux. A separately deployed files service is required.
Approval is manual in your browser. HTTP is allowed only for literal loopback
development with --allow-http. FILES_STATE_DIR overrides private local state.
For unattended use, set FILES_TOKEN and FILES_SERVER through your secret manager.
They override saved login without writing state; login/logout require them unset.
Environment authentication requires HTTPS, including during development.
Download saves to --output, or to the file's sanitized original name in the
current directory; it never overwrites. --public and share print a link anyone
can download without credentials until the file expires or is deleted, or
until unshare revokes all of its links. Treat each link like a password.
Transfer output is JSON; errors and login instructions go to stderr.`;

function argumentsFor(argv) {
  const [action, ...args] = argv;
  const definitions = {
    login: { server: { type: "string" }, "allow-http": { type: "boolean" } },
    status: {},
    upload: { expires: { type: "string" }, public: { type: "boolean" } },
    download: { output: { type: "string" } },
    list: { cursor: { type: "string" } },
    delete: {},
    share: {},
    unshare: {},
    logout: {},
  };
  requireValue(
    Object.hasOwn(definitions, action),
    "Unknown command; use files --help.",
  );
  let parsed;
  try {
    parsed = parseArgs({
      args,
      options: definitions[action],
      strict: true,
      allowPositionals: true,
      tokens: true,
    });
  } catch {
    throw new FilesError("Invalid command arguments; use files --help.");
  }
  const options = parsed.tokens.filter((item) => item.kind === "option");
  requireValue(
    new Set(options.map((item) => item.name)).size === options.length,
    "Duplicate command option.",
  );
  const withId = ["download", "delete", "share", "unshare"].includes(action);
  const expected = withId || action === "upload" ? 1 : 0;
  requireValue(
    parsed.positionals.length === expected,
    "Incorrect positional arguments; use files --help.",
  );
  const positional = parsed.positionals[0];
  if (withId)
    requireValue(UUID.test(positional), "File ID must be a UUID, not a URL.");
  if (action === "download")
    requireValue(parsed.values.output !== "", "Output path is empty.");
  if (action === "login")
    parsed.values.server = origin(
      parsed.values.server,
      parsed.values["allow-http"],
    );
  if (action === "upload")
    parsed.values.expires = retention(parsed.values.expires);
  if (action === "list")
    requireValue(
      parsed.values.cursor === undefined ||
        (parsed.values.cursor.length > 0 &&
          parsed.values.cursor.length <= 4096),
      "Invalid cursor.",
    );
  return { action, positional, values: parsed.values };
}

async function main(argv, signal, secrets) {
  if (
    !argv.length ||
    (argv.length === 1 && ["--help", "-h"].includes(argv[0]))
  ) {
    process.stdout.write(help + "\n");
    return;
  }
  const { action, positional, values } = argumentsFor(argv);
  const environmentAuth =
    process.env.FILES_TOKEN !== undefined ||
    process.env.FILES_SERVER !== undefined;
  let credentials;
  let state;
  if (environmentAuth) {
    requireValue(
      Boolean(process.env.FILES_TOKEN && process.env.FILES_SERVER),
      "Set both FILES_TOKEN and FILES_SERVER, or unset both to use saved login.",
    );
    requireValue(
      action !== "login" && action !== "logout",
      "Unset FILES_TOKEN and FILES_SERVER before login/logout. Revoke machine tokens on the server.",
    );
    credentials = {
      server: origin(process.env.FILES_SERVER),
      accessToken: token(process.env.FILES_TOKEN),
      expiresAt: null,
    };
  } else {
    state = new State();
    const exists = await state.prepare(action === "login");
    if (action === "login")
      return login(state, values.server, values["allow-http"] === true, signal);
    credentials = exists ? await state.read() : null;
  }
  if (!credentials && (action === "status" || action === "logout"))
    return { authenticated: false };
  requireValue(credentials, "Not logged in; run files login --server ORIGIN.");
  secrets.push(credentials.accessToken);
  const client = new Client(
    credentials.server,
    credentials.accessToken,
    signal,
  );
  if (action === "status") return status(client, credentials, environmentAuth);
  if (action === "logout") return logout(state, signal);
  requireValue(
    environmentAuth || credentials.expiresAt > Date.now(),
    "Saved login expired; login again.",
  );
  if (action === "upload")
    return upload(
      client,
      positional,
      values.expires,
      values.public === true,
      signal,
    );
  if (action === "download")
    return download(client, positional, values.output, signal);
  if (action === "share") {
    const result = await client.request(`/api/files/${positional}/share`, {
      method: "POST",
      statuses: [201],
    });
    requireValue(Number.isSafeInteger(result?.expiresAt));
    return {
      url: publicUrl(result.url, credentials.server),
      expiresAt: result.expiresAt,
    };
  }
  if (action === "unshare") {
    const result = await client.request(`/api/files/${positional}/share`, {
      method: "DELETE",
    });
    requireValue(result?.unshared === true);
    return { unshared: true };
  }
  if (action === "delete") {
    const result = await client.request(`/api/files/${positional}`, {
      method: "DELETE",
    });
    requireValue(result?.deleted === true);
    return { deleted: true };
  }
  const query =
    values.cursor === undefined
      ? ""
      : `?cursor=${encodeURIComponent(values.cursor)}`;
  const result = await client.request(`/api/files${query}`);
  requireValue(
    Array.isArray(result?.files) &&
      (result.nextCursor === null ||
        (typeof result.nextCursor === "string" &&
          result.nextCursor.length <= 4096)),
  );
  return {
    files: result.files.map((file) => fileMetadata(file)),
    nextCursor: result.nextCursor,
  };
}

const controller = new AbortController();
let signalExit = 0;
const interrupt = () => {
  signalExit = 130;
  controller.abort();
};
const terminate = () => {
  signalExit = 143;
  controller.abort();
};
process.once("SIGINT", interrupt);
process.once("SIGTERM", terminate);
try {
  const [major, minor] = process.versions.node.split(".").map(Number);
  requireValue(
    major > 22 || (major === 22 && minor >= 12),
    "Node.js >=22.12 is required.",
  );
  const secrets = [];
  const result = await main(process.argv.slice(2), controller.signal, secrets);
  if (result !== undefined)
    process.stdout.write(jsonOutput(result, secrets) + "\n");
} catch (error) {
  // Never print native error messages: they can contain paths, URLs, tokens or bodies.
  const message = controller.signal.aborted
    ? "Cancelled."
    : error instanceof FilesError
      ? error.message
      : "Operation failed; check local paths, permissions and service configuration.";
  process.stderr.write(`files: ${message}\n`);
  process.exitCode = signalExit || 1;
} finally {
  process.removeListener("SIGINT", interrupt);
  process.removeListener("SIGTERM", terminate);
}
