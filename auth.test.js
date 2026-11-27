"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { createAuthService } = require("./auth.js");

async function withAuth(options, run) {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "codeshield-auth-"));
  const auth = createAuthService({
    filePath: path.join(directory, "users.json"),
    adminEmail: options.adminEmail,
    adminPassword: options.adminPassword
  });
  try {
    await auth.initialize();
    await run(auth, directory);
  } finally {
    fs.rmSync(directory, { recursive: true, force: true });
  }
}

test("sign-up creates a regular account and sign-in issues a revocable session", async () => {
  await withAuth({}, async (auth) => {
    const result = await auth.signUp("  student@example.com ", "a-long-example-password");
    assert.equal(result.user.role, "user");
    assert.equal(result.user.email, "student@example.com");

    const signedIn = await auth.signIn("STUDENT@example.com", "a-long-example-password");
    assert.equal(signedIn.user.id, result.user.id);
    assert.equal(auth.getUserForSession(signedIn.token).id, result.user.id);
    auth.signOut(signedIn.token);
    assert.equal(auth.getUserForSession(signedIn.token), null);
  });
});

test("rejects weak passwords and duplicate accounts", async () => {
  await withAuth({}, async (auth) => {
    assert.match((await auth.signUp("student@example.com", "short")).error, /12 and 128/);
    await auth.signUp("student@example.com", "a-long-example-password");
    assert.match((await auth.signUp("STUDENT@example.com", "another-long-password")).error, /already exists/);
    assert.equal(await auth.signIn("student@example.com", "wrong-long-password"), null);
  });
});

test("bootstraps an administrator without exposing password data", async () => {
  await withAuth({ adminEmail: "admin@example.com", adminPassword: "a-very-long-admin-password" }, async (auth, directory) => {
    const users = auth.listUsers();
    assert.equal(users.length, 1);
    assert.equal(users[0].role, "admin");
    assert.equal(Object.prototype.hasOwnProperty.call(users[0], "passwordHash"), false);
    const stored = fs.readFileSync(path.join(directory, "users.json"), "utf8");
    assert.equal(stored.includes("a-very-long-admin-password"), false);

    const signedIn = await auth.signIn("admin@example.com", "a-very-long-admin-password");
    assert.equal(auth.getUserForSession(signedIn.token).role, "admin");
  });
});
