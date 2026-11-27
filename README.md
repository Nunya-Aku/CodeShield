# CodeShield

A small, local web app for advisory static checks of **HTML, CSS, and Python**. It reports severity, file and line, why a pattern can be risky, and a suggested remediation. It includes local SVG coding illustrations on the homepage, scanner, and admin dashboard; it does not depend on third-party image hosts. It does not execute scanned code or send source files to a server.

## Accounts and administrator

Users can create an account, log in, and sign out. Account passwords are stored as salted scrypt hashes. New sign-ups receive the standard user role. To bootstrap the initial administrator, configure both variables before the first run:

```powershell
$env:CODESHIELD_ADMIN_EMAIL = "admin@example.com"
$env:CODESHIELD_ADMIN_PASSWORD = "use-a-unique-password-of-at-least-12-characters"
node .\server.js
```

The initial admin is created once and stored in `auth-data\users.json`; the password is never written to that file. Changing the environment password later does not reset an existing account, and this prototype has no password-reset flow. Keep this data directory private and backed up appropriately. To use a non-default directory, set `CODESHIELD_DATA_DIR` before starting. Sessions are held in memory, use HttpOnly/SameSite cookies, expire after 12 hours, and are cleared when the server restarts. The admin dashboard lists accounts and roles; administrator access is enforced by the server.

## Run

Requires Node.js 18 or newer; no packages need to be installed. If you already started the server, stop it with `Ctrl+C`, then run the commands above. Open <http://127.0.0.1:3000>. The homepage links to sign-up and log-in; after sign-in, the scanner is available, and administrators also see the admin dashboard.

Select supported source files or paste a snippet and choose its language. The scan runs in the browser. The app accepts at most 20 files, 1 MB per file, and 5 MB total. Use `Ctrl+C` in the terminal to stop the server.

To use a different port in PowerShell:

```powershell
$env:PORT = "3001"
node .\server.js
```

## Tests

```powershell
node --test .\scanner.test.js
```

Run all unit and HTTP integration tests with:

```powershell
node --test .\scanner.test.js .\auth.test.js .\server.test.js
```

## Limitations

These are lightweight pattern checks, not a complete SAST engine. They can miss vulnerabilities and produce false positives; context, dependencies, configuration, and runtime behavior are not fully assessed. Treat all output as educational guidance, verify changes, and use additional security testing before deployment. This prototype binds to localhost and is not production-ready or intended to be exposed to the public internet.
