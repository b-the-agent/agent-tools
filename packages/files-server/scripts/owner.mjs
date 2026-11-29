import { randomUUID } from "node:crypto";
import { lstat, open, realpath, unlink } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { emitKeypressEvents } from "node:readline";
import { parseArgs } from "node:util";
import { hashPassword } from "better-auth/crypto";

async function passwordInput(fromStdin) {
  if (fromStdin) {
    let value = "";
    for await (const chunk of process.stdin) {
      value += chunk.toString();
      if (value.length > 1024) throw new Error("Password input too long");
    }
    return value.replace(/\r?\n$/, "");
  }
  if (!process.stdin.isTTY)
    throw new Error("Use an interactive terminal or --password-stdin");
  process.stderr.write("New owner password (12–128 characters; hidden): ");
  emitKeypressEvents(process.stdin);
  process.stdin.setRawMode(true);
  process.stdin.resume();
  return new Promise((resolvePassword, reject) => {
    let value = "";
    const finish = (error) => {
      process.stdin.removeListener("keypress", onKey);
      process.stdin.setRawMode(false);
      process.stdin.pause();
      process.stderr.write("\n");
      if (error) reject(error);
      else resolvePassword(value);
    };
    const onKey = (text, key) => {
      if (key?.ctrl && key.name === "c") return finish(new Error("Cancelled"));
      if (key?.name === "return") return finish();
      if (key?.name === "backspace") value = [...value].slice(0, -1).join("");
      else if (text && !/[\p{C}]/u.test(text)) value += text;
      if (value.length > 128) finish(new Error("Password too long"));
    };
    process.stdin.on("keypress", onKey);
  });
}

try {
  const { values } = parseArgs({
    options: {
      email: { type: "string" },
      output: { type: "string" },
      "password-stdin": { type: "boolean" },
    },
  });
  const email = values.email?.trim().toLowerCase();
  if (
    !email ||
    !/^[^\s@'\p{C}]+@[^\s@'\p{C}]+\.[^\s@'\p{C}]+$/u.test(email) ||
    !values.output
  )
    throw new Error("Use --email ADDRESS --output PRIVATE_FILE");
  const output = resolve(values.output);
  const parent = dirname(output);
  const directory = await lstat(parent);
  if (
    !directory.isDirectory() ||
    directory.isSymbolicLink() ||
    directory.uid !== process.getuid() ||
    (directory.mode & 0o777) !== 0o700 ||
    (await realpath(parent)) !== parent
  )
    throw new Error(
      "Output parent must be a private, owned 0700 directory without symlinks",
    );
  const password = await passwordInput(values["password-stdin"]);
  if (
    password.length < 12 ||
    password.length > 128 ||
    /[\r\n\0]/.test(password)
  )
    throw new Error("Password must be 12–128 characters on one line");
  const hash = await hashPassword(password);
  const quote = (value) => `'${value.replace(/'/g, "''")}'`;
  const id = quote(randomUUID());
  const now = quote(new Date().toISOString());
  const sql = `INSERT INTO "user" (id,name,email,emailVerified,createdAt,updatedAt)
VALUES (CASE WHEN EXISTS(SELECT 1 FROM "user") THEN NULL ELSE ${id} END,'Owner',${quote(email)},0,${now},${now});
INSERT INTO "account" (id,accountId,providerId,userId,password,createdAt,updatedAt)
VALUES (${quote(randomUUID())},${id},'credential',${id},${quote(hash)},${now},${now});
`;
  const file = await open(output, "wx", 0o600);
  try {
    await file.writeFile(sql);
    await file.sync();
  } catch (error) {
    await unlink(output);
    throw error;
  } finally {
    await file.close();
  }
  process.stdout.write(
    "Private provisioning SQL created. Apply it only to a fresh auth database, then remove the file. No remote changes were made.\n",
  );
} catch {
  // Native errors can contain filesystem paths or credential-bearing SQL.
  process.stderr.write(
    "Owner setup failed. Check arguments, private output directory, password length, and that the output does not already exist.\n",
  );
  process.exitCode = 1;
}
