"use strict";

const http = require("node:http");
const fs = require("node:fs");
const path = require("node:path");
const { createAuthService } = require("./auth.js");

const PORT = Number(process.env.PORT) || 3000;
const SESSION_COOKIE = "codeshield_session";
const root = __dirname;
const dataDirectory = process.env.CODESHIELD_DATA_DIR
  ? path.resolve(root, process.env.CODESHIELD_DATA_DIR)
  : path.join(root, "auth-data");
const auth = createAuthService({
  filePath: path.join(dataDirectory, "users.json"),
  adminEmail: process.env.CODESHIELD_ADMIN_EMAIL,
  adminPassword: process.env.CODESHIELD_ADMIN_PASSWORD
});
const loginAttempts = new Map();
const FILES = Object.freeze({
  "/": { name: "index.html", type: "text/html; charset=utf-8" },
  "/scanner.js": { name: "scanner.js", type: "text/javascript; charset=utf-8" },
  "/app.js": { name: "app.js", type: "text/javascript; charset=utf-8" },
  "/assets/client-code.svg": { name: "assets/client-code.svg", type: "image/svg+xml" },
  "/assets/admin-code.svg": { name: "assets/admin-code.svg", type: "image/svg+xml" }
});

function sendJson(response, statusCode, data, headers) {
  response.writeHead(statusCode, Object.assign({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff"
  }, headers || {}));
  response.end(JSON.stringify(data));
}

function getCookie(request, name) {
  const cookies = (request.headers.cookie || "").split(";");
  for (const cookie of cookies) {
    const separator = cookie.indexOf("=");
    if (separator > -1 && cookie.slice(0, separator).trim() === name) {
      return cookie.slice(separator + 1).trim();
    }
  }
  return "";
}

function sessionCookie(token, request) {
  const secure = request.socket.encrypted ? "; Secure" : "";
  return SESSION_COOKIE + "=" + token + "; Path=/; HttpOnly; SameSite=Strict; Max-Age=" +
    auth.sessionTtlSeconds + secure;
}

function clearSessionCookie(request) {
  const secure = request.socket.encrypted ? "; Secure" : "";
  return SESSION_COOKIE + "=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0" + secure;
}

async function readJsonBody(request) {
  let body = "";
  for await (const chunk of request) {
    body += chunk.toString("utf8");
    if (Buffer.byteLength(body, "utf8") > 16 * 1024) {
      const error = new Error("Request body is too large.");
      error.statusCode = 413;
      throw error;
    }
  }
  try {
    const parsed = JSON.parse(body);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Expected a JSON object.");
    }
    return parsed;
  } catch {
    const error = new Error("Send a valid JSON object.");
    error.statusCode = 400;
    throw error;
  }
}

function hasSameOrigin(request) {
  const origin = request.headers.origin;
  if (!origin) {
    return true;
  }
  const protocol = request.socket.encrypted ? "https:" : "http:";
  try {
    return new URL(origin).origin === protocol + "//" + request.headers.host;
  } catch {
    return false;
  }
}

function allowLoginAttempt(key) {
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const limit = 10;
  let attempt = loginAttempts.get(key);
  if (!attempt || now - attempt.startedAt >= windowMs) {
    attempt = { startedAt: now, count: 0 };
    loginAttempts.set(key, attempt);
  }
  if (loginAttempts.size > 10000) {
    for (const [ip, value] of loginAttempts) {
      if (now - value.startedAt >= windowMs) loginAttempts.delete(ip);
    }
  }
  return attempt.count < limit;
}

function recordFailedLogin(key) {
  const attempt = loginAttempts.get(key);
  if (attempt) attempt.count += 1;
}

async function handleApi(request, response, pathname) {
  const token = getCookie(request, SESSION_COOKIE);
  const user = auth.getUserForSession(token);

  if (request.method === "GET" && pathname === "/api/me") {
    sendJson(response, 200, { user });
    return;
  }

  if (request.method === "POST") {
    if (!hasSameOrigin(request)) {
      sendJson(response, 403, { error: "Cross-origin requests are not allowed." });
      return;
    }
  }

  if (request.method === "POST" && pathname === "/api/signup") {
    if (!String(request.headers["content-type"] || "").toLowerCase().startsWith("application/json")) {
      sendJson(response, 415, { error: "Content-Type must be application/json." });
      return;
    }
    const body = await readJsonBody(request);
    const result = await auth.signUp(body.email, body.password);
    if (result.error) {
      sendJson(response, 400, { error: result.error });
      return;
    }
    const signedIn = await auth.signIn(body.email, body.password);
    sendJson(response, 201, { user: signedIn.user }, { "Set-Cookie": sessionCookie(signedIn.token, request) });
    return;
  }

  if (request.method === "POST" && pathname === "/api/login") {
    if (!String(request.headers["content-type"] || "").toLowerCase().startsWith("application/json")) {
      sendJson(response, 415, { error: "Content-Type must be application/json." });
      return;
    }
    const key = request.socket.remoteAddress || "unknown";
    if (!allowLoginAttempt(key)) {
      sendJson(response, 429, { error: "Too many failed sign-in attempts. Try again in 15 minutes." });
      return;
    }
    const body = await readJsonBody(request);
    const signedIn = await auth.signIn(body.email, body.password);
    if (!signedIn) {
      recordFailedLogin(key);
      sendJson(response, 401, { error: "Email or password is incorrect." });
      return;
    }
    loginAttempts.delete(key);
    sendJson(response, 200, { user: signedIn.user }, { "Set-Cookie": sessionCookie(signedIn.token, request) });
    return;
  }

  if (request.method === "POST" && pathname === "/api/logout") {
    auth.signOut(token);
    sendJson(response, 200, { user: null }, { "Set-Cookie": clearSessionCookie(request) });
    return;
  }

  if (request.method === "GET" && pathname === "/api/admin/users") {
    if (!user) {
      sendJson(response, 401, { error: "Sign in to continue." });
      return;
    }
    if (user.role !== "admin") {
      sendJson(response, 403, { error: "Administrator access is required." });
      return;
    }
    const users = auth.listUsers();
    sendJson(response, 200, { users, totalUsers: users.length, administratorCount: users.filter((item) => item.role === "admin").length });
    return;
  }

  sendJson(response, 404, { error: "API endpoint not found." });
}

const server = http.createServer(async (request, response) => {
  const parsedUrl = new URL(request.url, "http://127.0.0.1");
  if (parsedUrl.pathname.startsWith("/api/")) {
    try {
      await handleApi(request, response, parsedUrl.pathname);
    } catch (error) {
      if (response.headersSent) {
        response.destroy();
        return;
      }
      if (error.statusCode) {
        sendJson(response, error.statusCode, { error: error.message });
        return;
      }
      console.error("API request failed:", error.message);
      sendJson(response, 500, { error: "The request could not be completed." });
    }
    return;
  }

  if (request.method !== "GET") {
    response.writeHead(405, { Allow: "GET", "Content-Type": "text/plain; charset=utf-8" });
    response.end("Method not allowed");
    return;
  }

  const asset = FILES[parsedUrl.pathname];
  if (!asset) {
    response.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    response.end("Not found");
    return;
  }

  fs.readFile(path.join(root, asset.name), (error, contents) => {
    if (error) {
      console.error("Could not read " + asset.name + ":", error.message);
      response.writeHead(500, { "Content-Type": "text/plain; charset=utf-8" });
      response.end("Unable to load the application.");
      return;
    }
    response.writeHead(200, {
      "Content-Type": asset.type,
      "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "no-referrer",
      "Cache-Control": "no-store"
    });
    response.end(contents);
  });
});

auth.initialize().then(() => {
  server.listen(PORT, "127.0.0.1", () => {
    console.log("CodeShield is running at http://127.0.0.1:" + PORT);
    console.log("Configure CODESHIELD_ADMIN_EMAIL and CODESHIELD_ADMIN_PASSWORD to bootstrap the first admin.");
    console.log("Scanned source code is processed in the browser and is not sent to this server.");
  });
}).catch((error) => {
  console.error("CodeShield could not initialize authentication:", error.message);
  process.exitCode = 1;
});

server.on("error", (error) => {
  console.error("CodeShield server failed:", error.message);
  process.exitCode = 1;
});
