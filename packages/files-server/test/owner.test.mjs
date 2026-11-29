import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtemp, readFile, realpath, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { verifyPassword } from "better-auth/crypto";

test("owner provisioning keeps passwords private and never resets an existing owner", async () => {
  const dir = await mkdtemp(join(await realpath(tmpdir()), "files-owner-"));
  const file = join(dir, "owner.sql");
  const password = "a-disposable-provisioning-password";
  const run = (input) =>
    spawnSync(
      process.execPath,
      [
        new URL("../scripts/owner.mjs", import.meta.url).pathname,
        "--email",
        "Owner@Example.com",
        "--output",
        file,
        "--password-stdin",
      ],
      {
        input,
        encoding: "utf8",
        env: { PATH: process.env.PATH, HOME: dir },
      },
    );
  const db = new DatabaseSync(":memory:");
  try {
    const result = run(`${password}\n`);
    assert.equal(result.status, 0, result.stderr);
    assert.ok(
      !result.stdout.includes(password) && !result.stderr.includes(password),
    );
    assert.equal((await stat(file)).mode & 0o777, 0o600);
    const sql = await readFile(file, "utf8");
    assert.ok(!sql.includes(password));
    db.exec(
      await readFile(
        new URL("../migrations/0001_auth.sql", import.meta.url),
        "utf8",
      ),
    );
    db.exec(sql);
    const user = db.prepare("SELECT * FROM user").get();
    assert.equal(user.email, "owner@example.com");
    const account = db.prepare("SELECT * FROM account").get();
    assert.equal(account.accountId, user.id);
    assert.equal(account.providerId, "credential");
    assert.ok(await verifyPassword({ hash: account.password, password }));
    assert.throws(() => db.exec(sql));
    assert.equal(
      db.prepare("SELECT password FROM account").get().password,
      account.password,
    );
    assert.notEqual(run("another-long-password\n").status, 0);
    assert.equal(await readFile(file, "utf8"), sql);
  } finally {
    db.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("owner provisioning rejects weak passwords without creating output", async () => {
  const dir = await mkdtemp(join(await realpath(tmpdir()), "files-owner-"));
  try {
    const output = join(dir, "owner.sql");
    const result = spawnSync(
      process.execPath,
      [
        new URL("../scripts/owner.mjs", import.meta.url).pathname,
        "--email",
        "owner@example.com",
        "--output",
        output,
        "--password-stdin",
      ],
      {
        input: "weak\n",
        encoding: "utf8",
        env: { PATH: process.env.PATH, HOME: dir },
      },
    );
    assert.notEqual(result.status, 0);
    await assert.rejects(stat(output), { code: "ENOENT" });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
