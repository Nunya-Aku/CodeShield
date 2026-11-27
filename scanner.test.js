"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const { languageForFile, scanSource, scanFiles } = require("./scanner.js");

test("supports only HTML, CSS, and Python file extensions", () => {
  assert.equal(languageForFile("page.HTML"), "HTML");
  assert.equal(languageForFile("theme.css"), "CSS");
  assert.equal(languageForFile("app.py"), "Python");
  assert.equal(languageForFile("script.js"), null);
});

test("reports Python code execution and suggests a safer approach", () => {
  const findings = scanSource("app.py", "value = eval(user_input)", "Python");
  assert.equal(findings.length, 1);
  assert.equal(findings[0].id, "PY001");
  assert.equal(findings[0].line, 1);
  assert.match(findings[0].fix, /Avoid evaluating input/);
});

test("does not warn for new-tab anchors already protected by noopener", () => {
  const findings = scanSource("page.html", '<a href="https://example.test" target="_blank" rel="noopener noreferrer">link</a>', "HTML");
  assert.equal(findings.length, 0);
});

test("scans only supported file types and orders findings by severity", () => {
  const findings = scanFiles([
    { name: "style.css", content: "x { width: expression(alert(1)); }" },
    { name: "script.js", content: "eval(input)" },
    { name: "app.py", content: "eval(value)" }
  ]);
  assert.deepEqual(findings.map((finding) => finding.id), ["PY001", "CSS002"]);
});
