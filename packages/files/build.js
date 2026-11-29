import { chmod, copyFile, mkdir, readdir } from "node:fs/promises";

// No runtime dependencies or bundler: preserve the small ESM module graph.
const source = new URL("./src/", import.meta.url);
const destination = new URL("./dist/", import.meta.url);
await mkdir(destination, { recursive: true });
for (const name of await readdir(source)) {
  if (name.endsWith(".js"))
    await copyFile(new URL(name, source), new URL(name, destination));
}
await chmod(new URL("cli.js", destination), 0o755);
