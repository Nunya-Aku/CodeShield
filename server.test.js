"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");

async function unusedPort() {
  const listener = http.createServer();
  await new Promise((resolve) => listener.listen(0, "127.0.0.1", resolve));
  const { port } = listener.address();
  await new Promise((resolve, reject) => listener.close((error) => error ? reject(error) : resolve()));
  return port;
}

async function waitForServer(url, child) {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    if (child.exitCode !== null) throw new Error("Test server exited during startup.");
    try {
      const response = await fetch(url);
      if (response.ok) return;
    } catch {
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
  }
  throw new Error("Test server did not start.");
}

test("homepage, authentication, and administrator authorization work over HTTP", async () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), "codeshield-http-"));
  const port = await unusedPort();
  const baseUrl = "http://127.0.0.1:" + port;
  const child = spawn(process.execPath, [path.join(__dirname, "server.js")], {
    cwd: __dirname,
    env: Object.assign({}, process.env, {
      PORT: String(port),
      CODESHIELD_ADMIN_EMAIL: "admin@example.test",
      CODESHIELD_ADMIN_PASSWORD: "test-only-admin-password",
      CODESHIELD_DATA_DIR: directory
    }),
    stdio: "ignore"
  });

  try {
    await waitForServer(baseUrl, child);
    const home = await fetch(baseUrl + "/");
    const homeHtml = await home.text();
    assert.equal(home.status, 200);
    assert.match(homeHtml, /Create a free account/);
    assert.match(homeHtml, /Zen Linen theme reference/);
    assert.match(homeHtml, /assets\/client-code\.svg/);
    assert.match(homeHtml, /assets\/admin-code\.svg/);
    const clientIllustration = await fetch(baseUrl + "/assets/client-code.svg");
    const adminIllustration = await fetch(baseUrl + "/assets/admin-code.svg");
    assert.equal(clientIllustration.status, 200);
    assert.equal(clientIllustration.headers.get("content-type"), "image/svg+xml");
    assert.equal(adminIllustration.status, 200);

    const anonymousAdmin = await fetch(baseUrl + "/api/admin/users");
    assert.equal(anonymousAdmin.status, 401);

    const signup = await fetch(baseUrl + "/api/signup", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "student@example.test", password: "student-example-password" })
    });
    const signupBody = await signup.json();
    const signupCookie = signup.headers.get("set-cookie");
    assert.equal(signup.status, 201);
    assert.equal(signupBody.user.role, "user");
    assert.match(signupCookie, /HttpOnly/);
    assert.match(signupCookie, /SameSite=Strict/);

    const deniedAdmin = await fetch(baseUrl + "/api/admin/users", {
      headers: { Cookie: signupCookie.split(";")[0] }
    });
    assert.equal(deniedAdmin.status, 403);

    const forbiddenOrigin = await fetch(baseUrl + "/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json", Origin: "https://untrusted.example" },
      body: JSON.stringify({ email: "student@example.test", password: "student-example-password" })
    });
    assert.equal(forbiddenOrigin.status, 403);

    const login = await fetch(baseUrl + "/api/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "admin@example.test", password: "test-only-admin-password" })
    });
    const loginBody = await login.json();
    const adminCookie = login.headers.get("set-cookie").split(";")[0];
    assert.equal(login.status, 200);
    assert.equal(loginBody.user.role, "admin");

    const adminUsers = await fetch(baseUrl + "/api/admin/users", { headers: { Cookie: adminCookie } });
    const adminBody = await adminUsers.json();
    assert.equal(adminUsers.status, 200);
    assert.equal(adminBody.totalUsers, 2);
    assert.equal(adminBody.users.some((user) => "passwordHash" in user), false);

    const logout = await fetch(baseUrl + "/api/logout", {
      method: "POST",
      headers: { Cookie: adminCookie }
    });
    assert.equal(logout.status, 200);
    const afterLogout = await fetch(baseUrl + "/api/me", { headers: { Cookie: adminCookie } });
    assert.equal((await afterLogout.json()).user, null);
  } finally {
    child.kill();
    await new Promise((resolve) => {
      if (child.exitCode !== null) {
        resolve();
      } else {
        child.once("exit", resolve);
        setTimeout(resolve, 3000);
      }
    });
    fs.rmSync(directory, { recursive: true, force: true });
  }
});
