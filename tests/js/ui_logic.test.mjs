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
import { formatApiError, dismissToast } from "../../src/admin_static/js/api.js";
import { collectServerFormPayload } from "../../src/admin_static/js/servers_form.js";
import { updateSetupReadinessBanner, renderTopBar, setTabActivator } from "../../src/admin_static/js/overview.js";
import { updateOuterOAuthArc } from "../../src/admin_static/js/astrolabe.js";
import { loadOAuthState, revokeClient, revokeSingleToken, revokeAllTokens } from "../../src/admin_static/js/oauth.js";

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

function makeClassList(initial = []) {
  const classes = new Set(initial);
  return {
    add(...cls) { cls.forEach((c) => classes.add(c)); },
    remove(...cls) { cls.forEach((c) => classes.delete(c)); },
    toggle(c, force) {
      if (force === undefined) {
        if (classes.has(c)) classes.delete(c);
        else classes.add(c);
      } else if (force) {
        classes.add(c);
      } else {
        classes.delete(c);
      }
    },
    contains(c) { return classes.has(c); },
  };
}

function makeFakeElement(tag = "div", initialClasses = []) {
  const attrs = new Map();
  const listeners = new Map();
  const el = {
    tagName: tag.toUpperCase(),
    textContent: "",
    value: "",
    checked: false,
    title: "",
    className: initialClasses.join(" "),
    dataset: {},
    children: [],
    classList: makeClassList(initialClasses),
    setAttribute(k, v) { attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.get(k); },
    appendChild(child) { this.children.push(child); return child; },
    insertBefore(child, ref) {
      const idx = ref ? this.children.indexOf(ref) : -1;
      if (idx >= 0) this.children.splice(idx, 0, child);
      else this.children.push(child);
      return child;
    },
    remove() {},
    querySelectorAll() { return []; },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    click() {
      (listeners.get("click") || []).forEach((fn) => fn());
    },
  };
  Object.defineProperty(el, "firstElementChild", {
    get() { return this.children[0] || null; },
  });
  Object.defineProperty(el, "options", {
    get() { return this.children; },
  });
  return el;
}

function withFakeDom(elementsMap, fn) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  globalThis.window = {
    matchMedia() { return { matches: true }; },
    requestAnimationFrame(cb) { cb(); },
  };
  globalThis.document = {
    addEventListener() {},
    getElementById(id) { return elementsMap.get(id) || null; },
    createElement(tag) { return makeFakeElement(tag); },
  };
  const restore = () => {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  };
  try {
    const result = fn();
    if (result && typeof result.then === "function") {
      return result.finally(restore);
    }
    restore();
    return result;
  } catch (err) {
    restore();
    throw err;
  }
}

test("servers_form: collectServerFormPayload always includes scopes (empty on blank/whitespace/comma-only, parsed on non-empty)", () => {
  resetSessionState();
  setState("editingServerId", "alpha");

  const makeFormElements = (scopesVal) => {
    const map = new Map();
    const fields = {
      "srv-id": { value: "alpha" },
      "srv-command": { value: "python3" },
      "srv-args": { value: "-c\npass" },
      "srv-cwd": { value: "" },
      "srv-description": { value: "desc" },
      "srv-pool-size": { value: "4" },
      "srv-idle-ttl": { value: "60" },
      "srv-host-alias": { value: "" },
      "srv-session-isolation": { value: "shared" },
      "srv-recycle-on-close": { checked: false },
      "srv-tool-prefix": { value: "" },
      "srv-include-tools": { value: "" },
      "srv-exclude-tools": { value: "" },
      "srv-scopes": { value: scopesVal },
      "srv-enabled": { checked: true },
      "srv-default": { checked: false },
      "env-rows": { querySelectorAll() { return []; } },
    };
    for (const [k, v] of Object.entries(fields)) map.set(k, v);
    return map;
  };

  for (const emptyInput of ["", "   ", " , , \t "]) {
    withFakeDom(makeFormElements(emptyInput), () => {
      const payload = collectServerFormPayload();
      assert.ok(Object.prototype.hasOwnProperty.call(payload, "scopes"));
      assert.deepEqual(payload.scopes, []);
    });
  }

  withFakeDom(makeFormElements("mcp:read, mcp:write  mcp:admin"), () => {
    const payload = collectServerFormPayload();
    assert.deepEqual(payload.scopes, ["mcp:read", "mcp:write", "mcp:admin"]);
  });
});

test("api: formatApiError combines detail/error with hint and safely falls back on non-JSON", () => {
  assert.equal(
    formatApiError({
      ok: false,
      status: 502,
      data: {
        error: "proxy_auth_error",
        detail: "Proxy rejected internal authentication (HTTP 401).",
        hint: "Verify MCP_BRIDGE_TOKEN.",
      },
    }),
    "Proxy rejected internal authentication (HTTP 401). Verify MCP_BRIDGE_TOKEN."
  );
  assert.equal(
    formatApiError({ ok: false, status: 502, data: { error: "proxy_auth_error", hint: "Check token." } }),
    "proxy_auth_error — Check token."
  );
  assert.equal(
    formatApiError({ ok: false, status: 502, data: null }, "Failed to load OAuth state"),
    "Failed to load OAuth state (HTTP 502)"
  );
  assert.equal(
    formatApiError({ ok: false, status: 0, data: null }, "Failed to load OAuth state"),
    "Failed to load OAuth state"
  );
});

test("overview: updateSetupReadinessBanner and renderTopBar surface proxy_auth_error", () => {
  resetSessionState();
  const els = new Map([
    ["setup-readiness-banner", makeFakeElement("div", ["hidden"])],
    ["badge-admin-text", makeFakeElement("span")],
    ["badge-admin-sealed", makeFakeElement("div")],
    ["badge-proxy-text", makeFakeElement("span")],
    ["badge-tunnel-isolated", makeFakeElement("div")],
    ["dot-proxy", makeFakeElement("span")],
    ["badge-bridge-text", makeFakeElement("span")],
    ["badge-bridge-health", makeFakeElement("div")],
    ["dot-bridge", makeFakeElement("span")],
    ["status-summary-dot", makeFakeElement("span")],
    ["status-summary-text", makeFakeElement("span")],
    ["mcp-switcher", makeFakeElement("select")],
    ["tab-oauth-badge", makeFakeElement("span")],
  ]);

  let activatedTab = null;
  setTabActivator((tab) => { activatedTab = tab; });

  const authErrOverview = {
    isolation: {
      admin_bind: "127.0.0.1:8030",
      proxy_bind: "127.0.0.1:8020",
      bridge_bind: "127.0.0.1:8010",
      public_host: "mcp.example.com",
      proxy_reachable: true,
      bridge_reachable: true,
    },
    oauth: {
      source: "offline_store",
      proxy_auth_error: "Proxy rejected internal authentication (HTTP 401).",
      pending_count: 0,
      tokens_count: 0,
    },
    servers: [{ id: "alpha", enabled: true }],
    bundles: [],
    default_server: "alpha",
  };

  withFakeDom(els, () => {
    setState("overview", authErrOverview);
    updateSetupReadinessBanner();
    const banner = els.get("setup-readiness-banner");
    assert.equal(banner.classList.contains("hidden"), false);
    assert.ok(banner.children[0].textContent.includes("Proxy rejected internal authentication (HTTP 401)."));
    assert.equal(banner.children[1].textContent, "Open Readiness & Doctor");
    banner.children[1].click();
    assert.equal(activatedTab, "diagnostics");

    renderTopBar(authErrOverview);
    assert.equal(els.get("badge-proxy-text").textContent, "8020 AUTH ERR");
    assert.equal(els.get("dot-proxy").className, "badge-dot dot-eclipse");
    assert.equal(els.get("status-summary-text").textContent, "1 FAULT");
    assert.equal(els.get("status-summary-dot").className, "badge-dot dot-eclipse");

    // Healthy state remains brass & ALL OK
    const healthyOverview = {
      ...authErrOverview,
      oauth: { source: "proxy", pending_count: 0, tokens_count: 2 },
    };
    setState("overview", healthyOverview);
    updateSetupReadinessBanner();
    assert.equal(banner.classList.contains("hidden"), true);

    renderTopBar(healthyOverview);
    assert.equal(els.get("badge-proxy-text").textContent, "8020 ISOLATED");
    assert.equal(els.get("dot-proxy").className, "badge-dot dot-brass");
    assert.equal(els.get("status-summary-text").textContent, "ALL OK");
    assert.equal(els.get("status-summary-dot").className, "badge-dot dot-brass");
  });
});

test("astrolabe: updateOuterOAuthArc renders eclipse red state for proxy_auth_error", () => {
  const outerArc = makeFakeElement("circle");
  const outerSub = makeFakeElement("text");
  const els = new Map([
    ["ring-outer-arc", outerArc],
    ["svg-outer-sublabel", outerSub],
  ]);

  withFakeDom(els, () => {
    updateOuterOAuthArc({
      isolation: { proxy_reachable: true },
      oauth: { proxy_auth_error: "Proxy rejected internal authentication (HTTP 403).", tokens_count: 1 },
    });
    assert.equal(outerArc.getAttribute("stroke"), "#DC2626");
    assert.equal(outerArc.classList.contains("is-offline"), true);
    assert.equal(outerSub.getAttribute("fill"), "#F87171");
    assert.equal(outerSub.textContent, "PROXY AUTH ERROR · CHECK TOKEN");

    // Healthy proxy clears is-offline and renders brass
    updateOuterOAuthArc({
      isolation: { proxy_reachable: true },
      oauth: { tokens_count: 3, pending_count: 0 },
    });
    assert.equal(outerArc.getAttribute("stroke"), "#D4AF37");
    assert.equal(outerArc.classList.contains("is-offline"), false);
    assert.equal(outerSub.textContent, "PROXY SEALED · 3 TOKENS");
  });
});

test("oauth: loadOAuthState shows/clears #oauth-error-banner and action error toasts include hint", async () => {
  resetSessionState();
  const els = new Map([
    ["oauth-error-banner", makeFakeElement("div", ["banner", "is-error", "hidden", "mono"])],
    ["oauth-source-badge", makeFakeElement("span")],
    ["oauth-pending-count", makeFakeElement("span")],
    ["oauth-clients-count", makeFakeElement("span")],
    ["oauth-tokens-count", makeFakeElement("span")],
    ["oauth-pending-grid", makeFakeElement("div")],
    ["oauth-clients-tbody", makeFakeElement("tbody")],
    ["oauth-tokens-tbody", makeFakeElement("tbody")],
    ["global-toast", makeFakeElement("div", ["hidden"])],
    ["global-toast-msg", makeFakeElement("span")],
  ]);

  const prevFetch = globalThis.fetch;
  try {
    await withFakeDom(els, async () => {
      // 1. HTTP 502 proxy_auth_error shows banner & sets SOURCE: AUTH ERROR
      globalThis.fetch = async () => ({
        ok: false,
        status: 502,
        async json() {
          return {
            error: "proxy_auth_error",
            detail: "Proxy rejected internal authentication (HTTP 401).",
            hint: "Verify MCP_BRIDGE_TOKEN parity.",
          };
        },
      });
      await loadOAuthState();
      const errBanner = els.get("oauth-error-banner");
      assert.equal(errBanner.classList.contains("hidden"), false);
      assert.ok(errBanner.textContent.includes("Proxy rejected internal authentication (HTTP 401)."));
      assert.ok(errBanner.textContent.includes("Verify MCP_BRIDGE_TOKEN parity."));
      assert.equal(els.get("oauth-source-badge").textContent, "SOURCE: AUTH ERROR");

      // 2. Action error toasts include hint
      await revokeClient("cli-1");
      assert.ok(els.get("global-toast-msg").textContent.includes("Verify MCP_BRIDGE_TOKEN parity."));
      await revokeSingleToken("tok-1");
      assert.ok(els.get("global-toast-msg").textContent.includes("Verify MCP_BRIDGE_TOKEN parity."));
      await revokeAllTokens();
      assert.ok(els.get("global-toast-msg").textContent.includes("Verify MCP_BRIDGE_TOKEN parity."));

      // 3. Non-JSON 502 safely falls back to HTTP status
      globalThis.fetch = async () => ({
        ok: false,
        status: 502,
        async json() { throw new SyntaxError("Unexpected token"); },
      });
      await loadOAuthState();
      assert.equal(errBanner.classList.contains("hidden"), false);
      assert.equal(errBanner.textContent, "Failed to load OAuth state (HTTP 502)");

      // 4. Subsequent OK response clears and hides banner and restores source badge
      globalThis.fetch = async () => ({
        ok: true,
        status: 200,
        async json() {
          return { source: "proxy", pending: [], clients: [], tokens: [] };
        },
      });
      await loadOAuthState();
      assert.equal(errBanner.classList.contains("hidden"), true);
      assert.equal(errBanner.textContent, "");
      assert.equal(els.get("oauth-source-badge").textContent, "SOURCE: LIVE PROXY");
      dismissToast();
    });
  } finally {
    globalThis.fetch = prevFetch;
  }
});
