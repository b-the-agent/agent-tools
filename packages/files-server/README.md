# files-server

Private file transfers for the [files CLI](../files/README.md). A Cloudflare Worker
handles Better Auth email/password sign-in, device approval, and authenticated
streaming transfers. R2 stores bytes; D1 stores auth and file metadata. There is
no public bucket, anonymous upload link or GitHub login. Owners can opt in to
unguessable public download links per file. An optional machine
credential supports unattended agents separately from browser/device sessions.

This replaces the removed `uploads` package. It is a new service, not a migration
of its Durable Objects, links, tokens or files. Source removal does **not** stop
an existing deployment or delete its storage. See replacement below.

## Account and device access

The operator provisions exactly one account offline and sets `ALLOWED_EMAIL` as
a private Worker secret. Only that email can sign in or use an existing session.
Public signup, social login, email delivery and self-service password recovery
are disabled. Do not commit your actual email, account IDs or production config.

On each Mac, Linux computer or agent, run `files login --server <HTTPS origin>`.
Open the printed URL in your browser, sign in, compare the displayed code with
the terminal, check the confirmation box, then approve. The password never goes
to the CLI. Codes last ten minutes; each approved CLI gets its own fixed 30-day
session. Re-run login when it expires. A session grants upload, download, list
and delete access to **all** owner files, not a read-only or per-file scope.

Visit `/` to revoke individual sessions. `files logout` revokes its own session.
Revocation affects subsequent requests, not bytes already downloaded or a
transfer already in progress. Protect browser cookies and the CLI's plaintext,
owner-only credential file; this is not protection against another process
running as the same OS user or root. No access token appears in browser JS,
session-list responses, file IDs, or download URLs.

## Machine access

An operator may configure **one shared machine token per deployment** for
unattended agents. It grants upload, download, list and delete access to all the
pinned owner's files, with no automatic expiry. It does not grant browser login,
session management or device approval. No database migration or public issuance
endpoint is needed; provisioning is an explicit operator action.

Generate 32 random bytes using a cryptographic random generator, encode them as
unpadded base64url, and prefix with `files_machine_`. Store that complete token
in the client secret manager as `FILES_TOKEN`. Store **only the SHA-256 hex digest
of the complete token text** on the Worker as `MACHINE_TOKEN_SHA256`, and set
`MACHINE_TOKEN_USER_ID` to the existing owner's exact D1 user ID. Use private
secret input or file/stdin piping, never literal credentials in shell arguments.
The owner must still match `ALLOWED_EMAIL` on every request. Do not provision a
new owner or reuse the Better Auth signing secret as a machine token.

The optional secrets are deliberately absent from `secrets.required`. If either
is missing, empty or invalid, machine access is disabled; browser/device sessions
continue to work. The client sends `Authorization: Bearer <token>` only over
HTTPS, with `FILES_SERVER` specifying the service origin. `GET /api/status`
checks file access without returning session or user data. Cookie-only requests
are not authenticated. Other browser/auth endpoints keep their existing rules.

To revoke all copies, delete `MACHINE_TOKEN_SHA256` from the Worker. To rotate,
replace its hash and update clients' `FILES_TOKEN` through their secret manager.
Do not delete/recreate the owner or rotate `BETTER_AUTH_SECRET`. Revocation takes
effect when the Worker configuration update reaches the serving instances; it
does not interrupt transfers already in progress. The machine token is not in
the browser session list and `files logout` does not revoke it. Removing the
Amp secret only stops future injection: previously copied tokens remain usable
until the server-side hash is removed or changed. All Orbs sharing this token
are revoked together; there is no per-Orb attribution or independent revocation.

## Deployment

Requires Node 22.12+ (Node 24 recommended), npm, Cloudflare Workers with sufficient
CPU/subrequest budget for password hashing and cleanup (use the paid Workers
plan), D1 and R2, and an HTTPS origin. Provider usage can incur charges. Nothing
below is run by the CLI installer or by a build. Authenticate and deploy only
when you intend to change your own Cloudflare account.

From the repository root:

```sh
npm ci --ignore-scripts
npm run types --workspace @agent-tools/files-server
npm run check --workspace @agent-tools/files-server
npm test --workspace @agent-tools/files-server
npm run build --workspace @agent-tools/files-server
```

The build is a local dry run. For deployment, work in `packages/files-server`:

1. Authenticate explicitly with `npx wrangler login` or your existing secret
   manager's scoped API token. Verify the account with `npx wrangler whoami`.
2. Copy `wrangler.jsonc` to an ignored `.local/wrangler.jsonc` in this package.
   Because paths resolve relative to the config file, set `main` to
   `../src/index.ts`, `assets.directory` to `../public`, `migrations_dir` to
   `../migrations`, and `$schema` to `../../../node_modules/wrangler/config-schema.json`.
   Use that private config with **every** subsequent Wrangler command.
3. Choose new, dedicated Worker, database and bucket names. Create the R2 bucket
   with `npx wrangler r2 bucket create <bucket>`. Never enable public R2 access,
   `r2.dev`, or a bucket custom domain. Create D1 with
   `npx wrangler d1 create <database>`, then place its returned ID and both names
   in the private config. Do not point this service at the old uploads bucket.
4. Set `vars.PUBLIC_ORIGIN` to the exact HTTPS origin, without a trailing slash.
   Use a Workers custom domain or your chosen `workers.dev` origin; configure
   the route explicitly. Requests to other hosts are rejected.
5. Apply the schema with
   `npx wrangler d1 migrations apply DB --remote --config .local/wrangler.jsonc`.
   This must be a fresh database. Do not apply these migrations to an unrelated
   auth database or reuse the old service's metadata.
6. Provision the account using the private-password workflow below. Set
   `ALLOWED_EMAIL` to the identical address with
   `npx wrangler secret put ALLOWED_EMAIL --config .local/wrangler.jsonc`.
   Set `BETTER_AUTH_SECRET` the same way, entering a new random secret of at
   least 32 bytes from your password manager at the private prompt. Never put
   either value into command arguments, chat, source or logs. Wrangler may
   offer to create the Worker when setting its first secret.
7. Review the private config, then explicitly deploy with
   `npx wrangler deploy --config .local/wrangler.jsonc`. Test `/healthz`, browser
   sign-in, CLI approval, a disposable upload/download, and session revocation
   over the actual HTTPS origin before relying on the service.

**Upgrading an existing deployment:** apply new migrations with the same
`migrations apply` command _before_ deploying the new Worker. Migrations are
additive (`0003_shares.sql` and `0004_uploads.sql` only create tables), so the running
Worker keeps working in between; the new Worker fails file requests until the
table exists.

### Provisioning the owner

Use the same email as `ALLOWED_EMAIL`. The command asks for the password without
echoing it, hashes it using the pinned Better Auth version, and writes an
exclusive `0600` SQL file. The output parent must be an owned `0700` directory
without symlinks. It never contacts Cloudflare or writes a database itself.

```sh
umask 077
mkdir -p .local/owner
node scripts/owner.mjs --email owner@example.com --output .local/owner/owner.sql
npx wrangler d1 execute DB --remote --config .local/wrangler.jsonc \
  --file .local/owner/owner.sql
# After confirming provisioning succeeded, remove the sensitive SQL file.
```

Passwords must be 12–128 characters. `--password-stdin` is available for a secret
manager pipe; never use a real password as a command argument or shell literal.
The SQL contains a password **hash** and remains sensitive. Keep any Wrangler
logs private too. The generated inserts refuse an existing owner instead of
resetting it. If importing fails partway through, inspect the fresh database
privately and recover deliberately; do not assume a partially imported account
can be repaired by rerunning setup. Existing-account password recovery is an
operator database action, not a public endpoint provided by this version.

## Transfers, expiry and security boundaries

- A single-request upload is at most **50 MiB**, including zero-byte files. It requires
  an exact Content-Length and SHA-256; the Worker streams through a fixed-length
  pipe and R2 verifies the checksum. Metadata becomes downloadable only after
  successful verification. Failed/interrupted uploads are not published.
- Larger files, up to **100 GiB**, upload in parts. `POST /api/uploads` with
  JSON `{ name, size, sha256, retentionSeconds?, public? }` returns an
  `uploadUrl`, `partSize` (64 MiB) and `partCount`. `PUT <uploadUrl>/<n>` each
  part `n` (1-based, exact `Content-Length`, every part `partSize` bytes except
  the last; parts may be retried or sent in parallel), then
  `POST <uploadUrl>/complete` returns the file and, when `public` was set, its
  public link. The upload URL is a 256-bit capability for that one pending
  upload, usable without other credentials, so tools such as curl can send
  parts; only its hash is stored. It stops working on completion or after
  24 hours, when cleanup aborts the unfinished upload. The server checks every
  part's length but does not re-hash the assembled file: the declared SHA-256
  is served with downloads for clients to verify.
- Retention is 60 seconds to 30 days, default **24 hours**, starting on successful
  completion. Access stops at expiry even if storage cleanup is delayed. A
  five-minute cron cleans expired objects and reconciles orphaned writes in
  bounded batches. Large backlogs/provider failures can delay deletion; no
  exact-time erasure or provider-backup erasure is promised.
- File IDs are identifiers, not credentials. Every file API request requires
  an allowlisted bearer session or the configured machine credential; browser cookies alone cannot call it. Downloads
  are private attachments with no-store headers. The CLI verifies hashes and
  never overwrites an existing destination. See its README for local protections.
- Public links are opt-in per file (`x-file-public: 1` on upload, or
  `POST /api/files/:id/share`) and served at `GET /d/<token>/<name>` without
  credentials, including from cross-site navigations. The token is 32 random
  bytes; D1 stores only its SHA-256 in the `share` table. A link works only
  while its file is ready and unexpired, so it ends at file expiry or deletion;
  `DELETE /api/files/:id/share` revokes all links for a file. The trailing name
  only helps `curl -O` and browsers choose a filename. Responses are
  `application/octet-stream` attachments with `nosniff`, `no-store`,
  `no-referrer`, `X-Frame-Options: DENY` and the restrictive CSP used for all
  responses, never inline previews. Anyone
  holding a link can download the file until then, and download traffic is not
  rate limited by this service; configure provider abuse limits.
- Production requires TLS. R2 remains private. **This is not end-to-end
  encryption**: the service operator/provider can read contents and metadata.
  Treat filenames/content as untrusted data; never execute them automatically.
- Better Auth owns password hashing, session validation and device-code issuance,
  claiming and redemption. A conditional D1 approval/denial transition enforces
  first-decision-wins around Better Auth 1.7.6's validate-then-update behavior.
  Re-check this integration and generated schema when upgrading Better Auth.
- Browser sign-in and cookie mutations require the configured Origin. Browser
  auth cookies are HTTP-only; production uses Secure cookies. No third-party
  scripts, analytics, CORS or inline file preview is enabled. Request errors log
  only static event names. Audit any account-wide logging separately.
- Better Auth uses D1-backed authentication rate limiting. There is no aggregate
  storage quota, virus scanner, MFA,
  webhook, MCP endpoint or automatic OS credential-store integration. Configure
  provider abuse limits and cost alerts. A malicious authorized agent can read
  or delete the owner's files and consume storage.

Monitor `files_request_failed` and `files_cleanup_failed` events. Do not add
request bodies, cookie/header dumps, SQL values or device codes to logs. Back up
D1 and protect those backups: session tokens are credentials. Rotating the auth
secret is not a substitute for deleting all sessions to revoke device-session
bearer tokens. Revoke machine access by removing or rotating its hash as described above.

## Local development

Use a **synthetic** owner/email and disposable secret in ignored `.dev.vars`:

```dotenv
ALLOWED_EMAIL=owner@example.com
BETTER_AUTH_SECRET=local-fixture-only-replace-for-any-real-deployment
```

From this package, use local bindings only:

```sh
npx wrangler d1 migrations apply DB --local
# Generate fixture owner SQL as above, then execute with --local, NOT --remote.
npm run dev -- --ip 127.0.0.1 --port 8787 \
  --var PUBLIC_ORIGIN:http://127.0.0.1:8787
# In a separate terminal:
files login --server http://127.0.0.1:8787 --allow-http
```

Never expose this fixture-password server publicly. Keep state in `.wrangler`
or an explicitly private `--persist-to` path. Tests remove inherited provider
credentials and use real local D1/R2 with synthetic accounts. `npm run format`,
`npm run check`, `npm test` and `npm run build` run the scoped verification.
Generated Worker types and build output are ignored.

## Replacing an existing uploads deployment

Old upload links, signed downloads, MCP clients, API tokens, webhook registrations
and Durable Object data are **not compatible**. Deploy this replacement to new
resources, provision your account, and approve each CLI independently. Retrieve
any old files you still need while the old deployment remains available. Do not
reuse the legacy bucket: this service's cleanup does not manage its object format.

After the new HTTPS workflow is verified and the operator authorizes cutover,
remove old MCP client registrations, retire the legacy Worker/routes/cron, revoke
its credentials, and decide explicitly what to retain or delete from its bucket
and Durable Objects. Those are separate destructive account operations; removing
this package's source or updating local tools never performs them.

Linux/Node 24 local Worker and CLI verification does not establish macOS or live
Cloudflare correctness. Run the deployed smoke test and a macOS transfer before
calling either environment verified.
