import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

for (const key of Object.keys(process.env)) {
  if (
    /^(CLOUDFLARE_|CF_|BETTER_AUTH_|MACHINE_TOKEN_|FILES_|ALLOWED_EMAIL$)/.test(
      key,
    )
  )
    delete process.env[key];
}
process.env.CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV = "false";

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.jsonc" },
      miniflare: {
        bindings: {
          BETTER_AUTH_SECRET:
            "fixture-auth-secret-not-for-production-0123456789",
          ALLOWED_EMAIL: "owner@example.com",
          PUBLIC_ORIGIN: "https://files.example.com",
          MACHINE_TOKEN_SHA256:
            "6ec8ca19c404580f3d691cbb9503766e92021180bb8a5051a72c4ef976721abe",
          MACHINE_TOKEN_USER_ID: "owner",
        },
      },
    }),
  ],
  test: {
    include: ["test/**/*.test.ts"],
    fileParallelism: false,
    testTimeout: 15000,
  },
});
