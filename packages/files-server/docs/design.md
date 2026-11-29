# Authenticated file transfers

Replace the one-time uploads package, not its live deployment automatically.
The Node files CLI runs on macOS/Linux; the Worker hosts Better Auth email/password
login and device approval, private R2 transfers, and D1 metadata. The repository
contains no real owner email: ALLOWED_EMAIL is required private configuration.

Public signup and password-reset endpoints are disabled. An explicit offline
operator command generates a private SQL file with a Better Auth password hash
for first-time owner provisioning. It refuses existing users rather than replacing
credentials. No public first-visitor-wins bootstrap. Only the configured email
can sign in or use an existing session. Browser cookies cannot be used through
the CLI bearer API accidentally; device approvals require a browser session.

Device codes last ten minutes and yield separate fixed-lifetime 30-day sessions.
Approval requires code confirmation and grants access to all of the owner's files.
The approval/denial transition is conditional in D1: first decision wins, including
concurrent decisions. Better Auth issues/claims/redeems codes and checks sessions.
The browser lists sessions without exposing bearer tokens and allows revocation.

Unattended agents can instead use one operator-provisioned machine token shared
across a deployment. The Worker stores only its SHA-256 digest and the pinned
owner ID in optional secrets. File access still checks the owner's current
allowlisted email; this credential never becomes a Better Auth session. Removing
or rotating the hash revokes all copies without affecting browser/device logins.
There is no automatic expiry. The CLI reads FILES_TOKEN and FILES_SERVER together
from its environment, requires HTTPS, bypasses saved state, and refuses
login/logout until both are unset. GET /api/status checks file access without
exposing identity or inventing a session.

POST /api/files streams raw bytes with Content-Length, x-file-name (URI encoded),
x-file-sha256 and x-file-retention-seconds. Maximum 50 MiB; retention 60 seconds to
30 days, default 24 hours. R2 verifies SHA-256. D1 reserves an uploading row first;
only successfully verified objects are published by a conditional update. A
bounded cron deletes expired/failed uploads and old auth records. Pending rows
are never physically removed until past a grace period, so late writes cannot
escape a later cleanup. R2 reconciliation also catches orphaned writes.

GET /api/files lists completed owner files, paginated by ID. GET /api/files/:id
returns metadata, GET /api/files/:id/content streams an attachment, DELETE revokes
before deleting bytes. IDs alone are not credentials. POST/DELETE /api/files/:id/share create and
revoke opt-in public links (`/d/<token>/<name>`), which are hashed 256-bit
capabilities bounded by the file's lifetime. No MCP,
webhooks, E2EE, antivirus or multipart/resumable upload in this first version.
Interrupted upload retries create a new file; they do not overwrite an existing one.

Browser pages inherit the previous tool's system font, blue accent, light/dark
palette and narrow responsive form layout. This is an operational login/approval
surface, not a visual redesign: clear labels, visible code, explicit approve/deny,
recoverable errors, accessible focus and no third-party scripts.

Verify with real local Workers D1/R2, the real Better Auth password/device flow,
cross-owner and revoked-session denial, expiry boundaries, byte/checksum failures,
concurrent decisions, and CLI-to-Worker transfers. Inspect browser desktop/mobile
login, error, approval, success and session-management states. Linux verification
does not establish macOS or deployed Cloudflare correctness.
