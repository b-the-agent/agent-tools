# Files replacement implementation plan

**Goal:** Replace uploads with authenticated CLI-to-CLI file transfers.
**Spec:** [design.md](design.md).
**Stack:** Node 22.12+, Better Auth 1.7.6, Cloudflare Workers/D1/R2.

- [x] Build packages/files with isolated public CLI tests against fixture HTTP.
- [x] Add Worker integration tests for email allowlist, closed signup, device
  approval/denial, bearer revocation and file round trips. Start with the missing
  route returning 404; verify the expected 401/201/200 contract fails first.
- [x] Implement src/auth.ts for Better Auth configuration, src/security.ts for
  request bounds/origin validation, src/files.ts for R2/D1 lifecycle and cleanup,
  src/index.ts for explicit route dispatch. Generate auth schema using the pinned
  Better Auth migration generator; add the file and maintenance tables.
- [x] Implement scripts/owner.mjs for non-echoing password input and exclusive
  0600 SQL output, not public provisioning; test its output against an isolated
  SQLite database and check that repeated provisioning cannot reset passwords.
- [x] Implement public/index.html, app.js and style.css for login, code review,
  explicit approval/denial and session revocation. Verify UI with disposable data.
- [x] Remove tracked packages/uploads files, update root docs and lockfile.
  Do not delete deployed resources or legacy data as a source-edit side effect.
- [x] Format, lint/type-check, test and dry-run build both packages. Exercise the
  built CLI against a local Worker, inspect screenshots, run lintapple and report
  remaining macOS/deployment limits. Leave changes uncommitted and unpushed.

Local verification used Node 24 on Linux, real emulated D1/R2, two separately
authorized CLI sessions, nonempty and empty transfers, deletion, no-clobber and
revocation. Browser checks covered login/errors, approval/denial and sessions on
desktop/mobile and light/dark themes; lintapple reported no findings. macOS,
minimum Node 22.12 and deployed Cloudflare remain unverified. Existing development
toolchain dependency advisories remain; no broad dependency upgrade was bundled
with this replacement. Source changes do not provision or retire live services.
