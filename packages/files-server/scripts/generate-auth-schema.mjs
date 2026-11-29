import { writeFile } from "node:fs/promises";
import { DatabaseSync } from "node:sqlite";
import { betterAuth } from "better-auth";
import { getMigrations } from "better-auth/db/migration";
import { authOptions } from "../src/auth.ts";

// Development-only generation against an empty in-memory database; never remote.
// Node 24+ is needed to import the TypeScript config without a build step.
const db = new DatabaseSync(":memory:");
try {
  const auth = betterAuth({
    ...authOptions({
      PUBLIC_ORIGIN: "https://files.example.com",
      BETTER_AUTH_SECRET: "schema-generation-placeholder-not-a-runtime-secret",
    }),
    database: db,
  });
  const migration = await getMigrations(auth.options);
  if (migration.schemaProblems.length)
    throw new Error("Schema generation failed");
  await writeFile(
    new URL("../migrations/0001_auth.sql", import.meta.url),
    await migration.compileMigrations(),
    { flag: "wx" },
  );
} finally {
  db.close();
}
