"use strict";

const pages = {
  home: document.getElementById("home-page"),
  login: document.getElementById("auth-page"),
  signup: document.getElementById("auth-page"),
  scanner: document.getElementById("scanner-page"),
  admin: document.getElementById("admin-page")
};
const guestNav = document.getElementById("guest-nav");
const userNav = document.getElementById("user-nav");
const authForm = document.getElementById("auth-form");
const authEmail = document.getElementById("auth-email");
const authPassword = document.getElementById("auth-password");
const authError = document.getElementById("auth-error");
let currentUser = null;
let authMode = "login";
let latestReport = null;

function setPage(page, updateLocation) {
  let destination = page;
  if ((destination === "scanner" || destination === "admin") && !currentUser) {
    destination = "login";
  }
  if (destination === "admin" && currentUser.role !== "admin") {
    destination = "scanner";
  }
  const activePage = pages[destination];
  new Set(Object.values(pages)).forEach((page) => {
    page.hidden = page !== activePage;
  });
  if (destination === "login" || destination === "signup") {
    setAuthMode(destination);
  }
  if (updateLocation) {
    history.replaceState(null, "", "#" + destination);
  }
  if (destination === "admin") {
    loadAdminDashboard();
  }
}

function setAuthMode(mode) {
  authMode = mode;
  document.getElementById("auth-heading").textContent = mode === "signup" ? "Create your account" : "Sign in to CodeShield";
  document.getElementById("auth-intro").textContent = mode === "signup"
    ? "Create an account to use the CodeShield scanner."
    : "Access your security scanner.";
  document.getElementById("auth-submit").textContent = mode === "signup" ? "Create account" : "Log in";
  document.getElementById("auth-switch").replaceChildren();
  const prompt = document.createElement("span");
  prompt.textContent = mode === "signup" ? "Already have an account? " : "New here? ";
  const switchButton = document.createElement("button");
  switchButton.className = "text-button";
  switchButton.type = "button";
  switchButton.dataset.page = mode === "signup" ? "login" : "signup";
  switchButton.textContent = mode === "signup" ? "Log in" : "Create an account";
  document.getElementById("auth-switch").append(prompt, switchButton);
  authPassword.autocomplete = mode === "signup" ? "new-password" : "current-password";
  document.getElementById("password-hint").hidden = mode !== "signup";
  authError.textContent = "";
}

function updateNavigation() {
  const signedIn = Boolean(currentUser);
  guestNav.hidden = signedIn;
  userNav.hidden = !signedIn;
  document.getElementById("user-label").textContent = signedIn ? currentUser.email : "";
  document.getElementById("admin-link").hidden = !signedIn || currentUser.role !== "admin";
}

async function requestJson(url, options) {
  const response = await fetch(url, Object.assign({ credentials: "same-origin" }, options || {}));
  let result;
  try {
    result = await response.json();
  } catch {
    throw new Error("The server returned an invalid response.");
  }
  if (!response.ok) {
    throw new Error(result.error || "The request could not be completed.");
  }
  return result;
}

document.addEventListener("click", (event) => {
  const pageButton = event.target.closest("[data-page]");
  if (pageButton) {
    setPage(pageButton.dataset.page, true);
  }
});

document.querySelector(".brand").addEventListener("click", (event) => {
  event.preventDefault();
  setPage("home", true);
});

document.getElementById("scanner-link").addEventListener("click", () => setPage("scanner", true));
document.getElementById("admin-link").addEventListener("click", () => setPage("admin", true));

document.getElementById("signout").addEventListener("click", async () => {
  try {
    await requestJson("/api/logout", { method: "POST" });
    currentUser = null;
    updateNavigation();
    setPage("home", true);
  } catch (error) {
    const adminPageVisible = !document.getElementById("admin-page").hidden;
    const errorBox = adminPageVisible ? document.getElementById("admin-error") : document.getElementById("status");
    errorBox.textContent = error.message;
  }
});

authForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const button = document.getElementById("auth-submit");
  button.disabled = true;
  authError.textContent = "";
  try {
    const result = await requestJson("/api/" + authMode, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: authEmail.value, password: authPassword.value })
    });
    currentUser = result.user;
    authForm.reset();
    updateNavigation();
    setPage("scanner", true);
  } catch (error) {
    authError.textContent = error.message;
  } finally {
    button.disabled = false;
  }
});

async function loadAdminDashboard() {
  const errorBox = document.getElementById("admin-error");
  const rows = document.getElementById("user-rows");
  errorBox.textContent = "";
  rows.replaceChildren();
  try {
    const result = await requestJson("/api/admin/users");
    const stats = document.getElementById("admin-stats");
    stats.replaceChildren();
    [
      "Accounts: " + result.totalUsers,
      "Administrators: " + result.administratorCount,
      "Standard users: " + (result.totalUsers - result.administratorCount)
    ].forEach((text) => {
      const badge = document.createElement("span");
      badge.className = "badge";
      badge.textContent = text;
      stats.append(badge);
    });
    result.users.forEach((user) => {
      const row = document.createElement("tr");
      const email = document.createElement("td");
      const role = document.createElement("td");
      const created = document.createElement("td");
      email.textContent = user.email;
      role.textContent = user.role;
      created.textContent = new Date(user.createdAt).toLocaleString();
      row.append(email, role, created);
      rows.append(row);
    });
  } catch (error) {
    errorBox.textContent = error.message;
  }
}

function showScanResults(findings, fileCount) {
  latestReport = {
    scanner: "CodeShield",
    scannedAt: new Date().toISOString(),
    supportedLanguages: ["HTML", "CSS", "Python"],
    filesScanned: fileCount,
    findings
  };
  const downloadButton = document.getElementById("download");
  const findingsBox = document.getElementById("findings");
  const countsBox = document.getElementById("counts");
  downloadButton.disabled = false;
  findingsBox.replaceChildren();
  countsBox.replaceChildren();
  const counts = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  findings.forEach((finding) => { counts[finding.severity] += 1; });
  Object.keys(counts).forEach((severity) => {
    const badge = document.createElement("span");
    badge.className = "badge " + severity;
    badge.textContent = severity + ": " + counts[severity];
    countsBox.append(badge);
  });
  if (!findings.length) {
    findingsBox.className = "empty";
    findingsBox.textContent = "No configured patterns were found. This does not prove the code is secure.";
    return;
  }
  findingsBox.className = "";
  findings.forEach((finding) => {
    const card = document.createElement("article");
    card.className = "finding " + finding.severity;
    const title = document.createElement("h3");
    title.textContent = finding.title;
    const location = document.createElement("div");
    location.className = "location";
    location.textContent = finding.severity + " · " + finding.language + " · " + finding.file + ":" + finding.line + " · " + finding.id;
    const code = document.createElement("code");
    code.textContent = finding.code;
    const explanation = document.createElement("p");
    explanation.textContent = "Why it matters: " + finding.explanation;
    const fix = document.createElement("p");
    fix.textContent = "Suggested fix: " + finding.fix;
    card.append(title, location, code, explanation, fix);
    findingsBox.append(card);
  });
}

document.getElementById("scan").addEventListener("click", async () => {
  const scanButton = document.getElementById("scan");
  const statusBox = document.getElementById("status");
  scanButton.disabled = true;
  statusBox.textContent = "";
  try {
    const selected = Array.from(document.getElementById("files").files || []);
    let files = [];
    if (selected.length) {
      if (selected.length > 20) throw new Error("Select no more than 20 files.");
      const unsupported = selected.filter((file) => !CodeShieldScanner.languageForFile(file.name));
      if (unsupported.length) throw new Error("Unsupported file type: " + unsupported.map((file) => file.name).join(", "));
      const tooLarge = selected.find((file) => file.size > 1024 * 1024);
      if (tooLarge) throw new Error(tooLarge.name + " exceeds the 1 MB per-file limit.");
      files = await Promise.all(selected.map(async (file) => ({
        name: file.name,
        content: await file.text()
      })));
    } else if (document.getElementById("source").value.trim()) {
      const extension = { HTML: "html", CSS: "css", Python: "py" }[document.getElementById("language").value];
      files = [{
        name: "pasted-snippet." + extension,
        content: document.getElementById("source").value
      }];
    } else {
      throw new Error("Choose one or more files or paste a code snippet.");
    }
    const totalBytes = files.reduce((total, file) => total + new Blob([file.content]).size, 0);
    if (totalBytes > 5 * 1024 * 1024) throw new Error("Selected source exceeds the 5 MB total limit.");
    showScanResults(CodeShieldScanner.scanFiles(files), files.length);
    statusBox.textContent = "Scanned " + files.length + " file(s) in this browser.";
  } catch (error) {
    statusBox.textContent = error.message;
  } finally {
    scanButton.disabled = false;
  }
});

document.getElementById("download").addEventListener("click", () => {
  if (!latestReport) return;
  const blob = new Blob([JSON.stringify(latestReport, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = "codeshield-report.json";
  link.click();
  URL.revokeObjectURL(url);
});

async function startApp() {
  try {
    const result = await requestJson("/api/me");
    currentUser = result.user;
  } catch (error) {
    document.getElementById("auth-error").textContent = error.message;
  }
  updateNavigation();
  const requestedPage = location.hash.slice(1) || "home";
  const knownPage = Object.prototype.hasOwnProperty.call(pages, requestedPage) ? requestedPage : "home";
  setPage(knownPage, false);
}

window.addEventListener("hashchange", () => {
  const requestedPage = location.hash.slice(1) || "home";
  const knownPage = Object.prototype.hasOwnProperty.call(pages, requestedPage) ? requestedPage : "home";
  setPage(knownPage, false);
});

startApp();
