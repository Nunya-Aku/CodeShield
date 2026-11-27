"use strict";

const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const { promisify } = require("node:util");

const scrypt = promisify(crypto.scrypt);
const SESSION_TTL_MS = 12 * 60 * 60 * 1000;
const PASSWORD_MIN_LENGTH = 12;
const PASSWORD_MAX_LENGTH = 128;
const DUMMY_SALT = Buffer.alloc(16, 7);
const DUMMY_HASH = Buffer.alloc(64, 3);

function publicUser(user) {
  return { id: user.id, email: user.email, role: user.role, createdAt: user.createdAt };
}

function normalizeEmail(email) {
  return typeof email === "string" ? email.trim().toLowerCase() : "";
}

function validEmail(email) {
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function safeEqual(left, right) {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);
  return leftBuffer.length === rightBuffer.length && crypto.timingSafeEqual(leftBuffer, rightBuffer);
}

function createAuthService(options) {
  const filePath = options.filePath;
  const usersByEmail = new Map();
  const sessions = new Map();

  function persistUsers() {
    const temporaryPath = filePath + ".tmp";
    fs.writeFileSync(temporaryPath, JSON.stringify(Array.from(usersByEmail.values()), null, 2), { mode: 0o600 });
    fs.renameSync(temporaryPath, filePath);
  }

  function loadUsers() {
    fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
    if (!fs.existsSync(filePath)) {
      fs.writeFileSync(filePath, "[]\n", { flag: "wx", mode: 0o600 });
    }

    const storedUsers = JSON.parse(fs.readFileSync(filePath, "utf8"));
    if (!Array.isArray(storedUsers)) {
      throw new Error("User data file must contain a JSON array.");
    }
    for (const user of storedUsers) {
      if (!user || typeof user.email !== "string" || typeof user.id !== "string" ||
          typeof user.passwordSalt !== "string" || typeof user.passwordHash !== "string" ||
          !["user", "admin"].includes(user.role)) {
        throw new Error("User data file contains an invalid account record.");
      }
      usersByEmail.set(user.email, user);
    }
  }

  async function createAccount(email, password, role) {
    const salt = crypto.randomBytes(16);
    const passwordHash = await scrypt(password, salt, 64, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
    const user = {
      id: crypto.randomUUID(),
      email,
      passwordSalt: salt.toString("hex"),
      passwordHash: passwordHash.toString("hex"),
      role,
      createdAt: new Date().toISOString()
    };
    usersByEmail.set(email, user);
    persistUsers();
    return user;
  }

  async function initialize() {
    loadUsers();
    const adminEmail = normalizeEmail(options.adminEmail);
    const adminPassword = options.adminPassword;
    if ((adminEmail && !adminPassword) || (!adminEmail && adminPassword)) {
      throw new Error("Set both CODESHIELD_ADMIN_EMAIL and CODESHIELD_ADMIN_PASSWORD, or set neither.");
    }
    if (adminEmail) {
      if (!validEmail(adminEmail)) {
        throw new Error("CODESHIELD_ADMIN_EMAIL must be a valid email address.");
      }
      if (adminPassword.length < PASSWORD_MIN_LENGTH || adminPassword.length > PASSWORD_MAX_LENGTH) {
        throw new Error("CODESHIELD_ADMIN_PASSWORD must be between 12 and 128 characters.");
      }
      const existing = usersByEmail.get(adminEmail);
      if (existing) {
        if (existing.role !== "admin") {
          existing.role = "admin";
          persistUsers();
        }
      } else {
        await createAccount(adminEmail, adminPassword, "admin");
      }
    }
  }

  async function signUp(emailInput, password) {
    const email = normalizeEmail(emailInput);
    if (!validEmail(email)) {
      return { error: "Enter a valid email address." };
    }
    if (typeof password !== "string" || password.length < PASSWORD_MIN_LENGTH || password.length > PASSWORD_MAX_LENGTH) {
      return { error: "Password must be between 12 and 128 characters." };
    }
    if (usersByEmail.has(email)) {
      return { error: "An account with that email already exists." };
    }
    const user = await createAccount(email, password, "user");
    return { user };
  }

  async function signIn(emailInput, password) {
    const email = normalizeEmail(emailInput);
    const user = usersByEmail.get(email);
    const salt = user ? Buffer.from(user.passwordSalt, "hex") : DUMMY_SALT;
    const expectedHash = user ? Buffer.from(user.passwordHash, "hex") : DUMMY_HASH;
    const passwordText = typeof password === "string" && password.length <= PASSWORD_MAX_LENGTH ? password : "";
    const actualHash = await scrypt(passwordText, salt, expectedHash.length, {
      N: 16384,
      r: 8,
      p: 1,
      maxmem: 64 * 1024 * 1024
    });
    if (!user || !safeEqual(actualHash, expectedHash)) {
      return null;
    }
    const token = crypto.randomBytes(32).toString("base64url");
    sessions.set(token, { userId: user.id, expiresAt: Date.now() + SESSION_TTL_MS });
    return { token, user: publicUser(user) };
  }

  function getUserForSession(token) {
    const session = sessions.get(token);
    if (!session) {
      return null;
    }
    if (session.expiresAt <= Date.now()) {
      sessions.delete(token);
      return null;
    }
    const user = Array.from(usersByEmail.values()).find((candidate) => candidate.id === session.userId);
    return user ? publicUser(user) : null;
  }

  function signOut(token) {
    if (token) {
      sessions.delete(token);
    }
  }

  function listUsers() {
    return Array.from(usersByEmail.values())
      .map(publicUser)
      .sort((left, right) => left.createdAt.localeCompare(right.createdAt));
  }

  return {
    initialize,
    signUp,
    signIn,
    signOut,
    getUserForSession,
    listUsers,
    sessionTtlSeconds: Math.floor(SESSION_TTL_MS / 1000)
  };
}

module.exports = { createAuthService, publicUser, PASSWORD_MIN_LENGTH, PASSWORD_MAX_LENGTH };
