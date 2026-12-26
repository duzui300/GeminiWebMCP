import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { computeLunarPhase } from "../../src/admin_static/js/almanac.js";
import { normalizeLogLevel } from "../../src/admin_static/js/logs.js";
import { isValidDnsLabel, buildReverseProxySnippet } from "../../src/admin_static/js/connect.js";
import { buildCurlCommandForSelectedStep } from "../../src/admin_static/js/tester.js";
import { setState, resetSessionState } from "../../src/admin_static/js/state.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STATIC_DIR = path.resolve(__dirname, "../../src/admin_static");
const JS_DIR = path.join(STATIC_DIR, "js");

test("almanac: computeLunarPhase returns valid phase metadata and SVG path", () => {
  const newMoon = computeLunarPhase(947182440);
  assert.equal(newMoon.name, "NEW MOON");
  assert.equal(newMoon.illumPct, 0);

  const fullMoon = computeLunarPhase(947182440 + Math.round(2551442.861 / 2));
  assert.equal(fullMoon.name, "FULL MOON");
  assert.equal(fullMoon.illumPct, 100);
  assert.ok(fullMoon.pathD.startsWith("M 18 6"));
});

test("logs: normalizeLogLevel maps WARN/ERR aliases", () => {
  assert.equal(normalizeLogLevel("warn"), "WARNING");
  assert.equal(normalizeLogLevel("ERR"), "ERROR");
  assert.equal(normalizeLogLevel(" info "), "INFO");
  assert.equal(normalizeLogLevel(""), "");
});

test("connect: isValidDnsLabel and buildReverseProxySnippet", () => {
  assert.equal(isValidDnsLabel("alpha-1"), true);
  assert.equal(isValidDnsLabel("a"), true);
  assert.equal(isValidDnsLabel("-bad"), false);
  assert.equal(isValidDnsLabel("bad_label"), false);
  assert.equal(isValidDnsLabel(""), false);

  const servers = [{ id: "alpha", host_alias: "alpha", enabled: true }];
  const bundles = [{ id: "dev", host_alias: "dev-tools" }];
  const caddy = buildReverseProxySnippet("caddy", "mcp.example.com", servers, "8020", bundles);
  assert.ok(caddy.includes("alpha.mcp.example.com"));
  assert.ok(caddy.includes("dev-tools.mcp.example.com"));
  assert.ok(caddy.includes("127.0.0.1:8020"));
});

test("tester: buildCurlCommandForSelectedStep builds safe redacted curl command", () => {
  resetSessionState();
  setState("testResult", {
    target: "proxy",
    endpoint: "http://127.0.0.1:8020/mcp/alpha",
    session_cleaned: true,
    steps: [
      {
        name: "tools/list",
        method: "POST",
        path: "/mcp/alpha",
        request_headers: {
          "Content-Type": "application/json",
          Authorization: "Bearer super-secret",
          "Mcp-Session-Id": "sess-123",
        },
        request_body: { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
      },
    ],
  });
  setState("selectedStepIdx", 0);

  const cmd = buildCurlCommandForSelectedStep();
  assert.ok(cmd.includes("curl -i -X POST 'http://127.0.0.1:8020/mcp/alpha'"));
  assert.ok(cmd.includes("Bearer <ACCESS_TOKEN>"));
  assert.ok(cmd.includes("<MCP_SESSION_ID>"));
  assert.ok(!cmd.includes("super-secret"));
});

test("structural modularity, CSP, and state encapsulation invariants for all admin JS modules", () => {
  const jsFiles = fs.readdirSync(JS_DIR).filter((f) => f.endsWith(".js")).sort();
  assert.ok(jsFiles.length >= 15, `Expected modular JS files, got ${jsFiles.length}`);

  const allTargets = [
    path.join(STATIC_DIR, "app.js"),
    ...jsFiles.map((f) => path.join(JS_DIR, f)),
  ];

  for (const fullPath of allTargets) {
    const rel = path.relative(STATIC_DIR, fullPath);
    const content = fs.readFileSync(fullPath, "utf8");
    const lineCount = content.split("\n").length;

    assert.doesNotThrow(
      () => execFileSync(process.execPath, ["--input-type=module", "--check"], { input: content, stdio: "pipe" }),
      `${rel} must be valid ES module syntax`
    );
    assert.ok(lineCount < 600, `${rel} has ${lineCount} lines (must be strictly < 600)`);
    assert.ok(!content.includes("innerHTML"), `${rel} must not use innerHTML`);
    assert.ok(!content.includes(".style."), `${rel} must not mutate .style.`);
    assert.ok(!content.includes("https://"), `${rel} must not contain external https:// URLs`);

    if (rel !== path.join("js", "state.js")) {
      const directStateAssign = /\bstate\.[a-zA-Z0-9_]+\s*=(?!=)/;
      assert.ok(
        !directStateAssign.test(content),
        `${rel} mutates state directly; use setState/patchState helpers from state.js`
      );
    }
  }
});
