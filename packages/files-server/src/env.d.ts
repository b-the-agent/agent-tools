// Wrangler generates required bindings. These operator-provided secrets are
// optional: omitting either disables machine authentication, not browser login.
interface Env {
  MACHINE_TOKEN_SHA256?: string;
  MACHINE_TOKEN_USER_ID?: string;
}
