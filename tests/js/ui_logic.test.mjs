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
import * as apiModule from "../../src/admin_static/js/api.js";
import * as uiHelpersModule from "../../src/admin_static/js/ui_helpers.js";
import { formatApiError } from "../../src/admin_static/js/api.js";
import { dismissToast, initRovingTablist } from "../../src/admin_static/js/ui_helpers.js";
import { collectServerFormPayload } from "../../src/admin_static/js/servers_form.js";
import { updateSetupReadinessBanner, renderTopBar, setTabActivator } from "../../src/admin_static/js/overview.js";
import { updateOuterOAuthArc, setAstrolabeHandlers, renderAstrolabe } from "../../src/admin_static/js/astrolabe.js";
import { setImportCallbacks, runImport } from "../../src/admin_static/js/servers_import.js";
import { loadOAuthState, revokeClient, revokeSingleToken, revokeAllTokens } from "../../src/admin_static/js/oauth.js";
import { statusMeta, formatSecondsLeft, pendingClientLabel, hostHintText, summarizeToolCounts } from "../../src/admin_static/js/simple_logic.js";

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

test("static ESM import graph across src/admin_static/ has zero circular dependencies", () => {
  const jsFiles = fs.readdirSync(JS_DIR).filter((f) => f.endsWith(".js")).sort();
  const allTargets = [
    path.join(STATIC_DIR, "app.js"),
    ...jsFiles.map((f) => path.join(JS_DIR, f)),
  ];

  const graph = new Map();
  const importRe = /^\s*(?:import|export)\s+(?:[^'"]*?\s+from\s+)?["']([^"']+)["']/gm;

  for (const fullPath of allTargets) {
    const rel = path.relative(STATIC_DIR, fullPath).replace(/\\/g, "/");
    const content = fs.readFileSync(fullPath, "utf8");
    const deps = [];
    for (const match of content.matchAll(importRe)) {
      const spec = match[1];
      if (!spec.startsWith(".")) continue;
      const resolved = path.relative(STATIC_DIR, path.resolve(path.dirname(fullPath), spec)).replace(/\\/g, "/");
      deps.push(resolved);
    }
    graph.set(rel, deps);
  }

  const visited = new Set();
  const stack = [];
  const inStack = new Set();
  const cycles = [];

  function dfs(node) {
    visited.add(node);
    stack.push(node);
    inStack.add(node);
    for (const dep of graph.get(node) || []) {
      if (inStack.has(dep)) {
        const idx = stack.indexOf(dep);
        cycles.push([...stack.slice(idx), dep].join(" -> "));
      } else if (!visited.has(dep) && graph.has(dep)) {
        dfs(dep);
      }
    }
    stack.pop();
    inStack.delete(node);
  }

  for (const node of graph.keys()) {
    if (!visited.has(node)) {
      dfs(node);
    }
  }

  assert.deepEqual(cycles, [], `Circular ESM imports detected:\n${cycles.join("\n")}`);
});

test("api.js exports only HTTP/CSRF transport and ui_helpers.js exports all 12 UI utilities", () => {
  assert.deepEqual(
    Object.keys(apiModule).sort(),
    ["apiFetch", "formatApiError", "setUnauthorizedHandler"]
  );
  assert.deepEqual(
    Object.keys(uiHelpersModule).sort(),
    [
      "announceStatus",
      "armOrConfirmAction",
      "createFocusTrap",
      "disarmButton",
      "dismissToast",
      "initRovingTablist",
      "initToastControls",
      "reconcileKeyedRows",
      "registerEscapeHandler",
      "setBannerState",
      "showToast",
      "updateTabBarOverflow",
    ]
  );
});

test("ui_helpers: initRovingTablist handles ArrowRight, ArrowLeft, Home, and End navigation", () => {
  const listeners = new Map();
  const focused = [];
  const activated = [];

  const makeTab = (name, disabled = false) => {
    const tab = makeFakeElement("button", ["tab-btn"]);
    tab.dataset.tab = name;
    tab.disabled = disabled;
    tab.setAttribute("role", "tab");
    tab.closest = (sel) => (sel === ".tab-btn" ? tab : null);
    tab.focus = () => focused.push(name);
    return tab;
  };

  const tabA = makeTab("workers");
  const tabB = makeTab("servers");
  const tabC = makeTab("oauth");
  const tabDisabled = makeTab("disabled", true);
  const allTabs = [tabA, tabB, tabC, tabDisabled];

  const container = {
    dataset: {},
    contains: (el) => allTabs.includes(el),
    querySelectorAll: () => allTabs,
    addEventListener(type, fn) { listeners.set(type, fn); },
  };

  initRovingTablist(container, {
    tabSelector: ".tab-btn",
    onActivate: (t) => activated.push(t.dataset.tab),
  });
  // Idempotent second init does not overwrite
  initRovingTablist(container, { tabSelector: ".tab-btn", onActivate: () => { throw new Error("duplicate init"); } });

  const fireKey = (target, key) => {
    let prevented = false;
    listeners.get("keydown")({ target, key, preventDefault() { prevented = true; } });
    return prevented;
  };

  assert.equal(fireKey(tabA, "ArrowRight"), true);
  assert.equal(tabB.getAttribute("aria-selected"), "true");
  assert.equal(tabB.getAttribute("tabindex"), "0");
  assert.equal(tabA.getAttribute("tabindex"), "-1");

  assert.equal(fireKey(tabB, "End"), true);
  assert.equal(tabC.getAttribute("aria-selected"), "true");

  assert.equal(fireKey(tabC, "ArrowRight"), true);
  assert.equal(tabA.getAttribute("aria-selected"), "true");

  assert.equal(fireKey(tabA, "ArrowLeft"), true);
  assert.equal(tabC.getAttribute("aria-selected"), "true");

  assert.equal(fireKey(tabC, "Home"), true);
  assert.equal(tabA.getAttribute("aria-selected"), "true");

  assert.deepEqual(focused, ["servers", "oauth", "workers", "oauth", "workers"]);
  assert.deepEqual(activated, ["servers", "oauth", "workers", "oauth", "workers"]);
});

test("servers_import: setImportCallbacks invokes injected loadServers and showReloadBanner on apply", async () => {
  resetSessionState();
  const prevFetch = globalThis.fetch;
  const bannerCalls = [];
  let reloaded = 0;

  const els = new Map([
    ["import-result", makeFakeElement("div", ["hidden"])],
    ["import-error-list", makeFakeElement("div", ["hidden"])],
    ["import-json-input", Object.assign(makeFakeElement("textarea"), { value: '{"mcpServers":{"a":{"command":"python3"}}}' })],
    ["import-json-status", makeFakeElement("span")],
    ["import-server-count", makeFakeElement("span")],
    ["btn-import-apply", makeFakeElement("button")],
    ["btn-import-preview", makeFakeElement("button")],
    ["import-mode", Object.assign(makeFakeElement("select"), { value: "merge" })],
    ["import-confirm-replace", makeFakeElement("input")],
    ["btn-import-confirm-apply", makeFakeElement("button")],
    ["import-diff-summary", makeFakeElement("span")],
    ["import-dryrun-badge", makeFakeElement("span")],
    ["import-renamed-section", makeFakeElement("div", ["hidden"])],
    ["import-renamed-list", makeFakeElement("div")],
    ["import-diff-rows", makeFakeElement("div")],
    ["import-warnings-section", makeFakeElement("div", ["hidden"])],
    ["import-warnings-list", makeFakeElement("ul")],
    ["import-replace-guard", makeFakeElement("div", ["hidden"])],
    ["global-toast", makeFakeElement("div", ["hidden"])],
    ["global-toast-msg", makeFakeElement("span")],
  ]);

  try {
    setImportCallbacks({
      loadServers: async () => { reloaded += 1; },
      showReloadBanner: (info, prefix) => bannerCalls.push({ info, prefix }),
    });
    globalThis.fetch = async (url) => {
      if (url === "/api/overview") {
        return { ok: false, status: 204, async json() { return null; } };
      }
      return {
        ok: true,
        status: 200,
        async json() {
          return {
            dry_run: false,
            imported_ids: ["a"],
            default_server: "a",
            added: ["a"],
            overwritten: [],
            removed: [],
            unchanged: [],
            reload: { reloaded: true, servers: ["a"] },
          };
        },
      };
    };

    await withFakeDom(els, async () => {
      await runImport(false);
      assert.equal(reloaded, 1);
      assert.equal(bannerCalls.length, 1);
      assert.equal(bannerCalls[0].prefix, "Imported 1 server(s)");
      dismissToast();
    });
  } finally {
    setImportCallbacks({ loadServers: null, showReloadBanner: null });
    globalThis.fetch = prevFetch;
  }
});

test("astrolabe: setAstrolabeHandlers injects fault log jump and worker selection cleanly", () => {
  resetSessionState();
  const selected = [];
  const jumped = [];
  const workersGroup = makeFakeElement("g");

  const makeSvgFake = (tag) => {
    const el = makeFakeElement(tag);
    el.removeAttribute = () => {};
    el.querySelector = (sel) => {
      const cls = sel.startsWith(".") ? sel.slice(1) : sel;
      return el.children.find((c) => c.getAttribute("class") === cls) || null;
    };
    return el;
  };

  const els = new Map([
    ["svg-degree-ticks", makeSvgFake("g")],
    ["telemetry-epoch", makeFakeElement("span")],
    ["svg-outer-label", makeFakeElement("text")],
    ["ring-outer-arc", makeFakeElement("circle")],
    ["svg-outer-sublabel", makeFakeElement("text")],
    ["ring-outer-filigree", makeFakeElement("g")],
    ["svg-handshake-nodes", makeFakeElement("g")],
    ["ring-inner-base", makeFakeElement("circle")],
    ["svg-core-addr", makeFakeElement("text")],
    ["svg-core-state", makeFakeElement("text")],
    ["svg-worker-runes", workersGroup],
    ["kpi-sessions", makeFakeElement("div")],
    ["kpi-capacity", makeFakeElement("div")],
    ["kpi-polling", makeFakeElement("div")],
  ]);

  setAstrolabeHandlers({
    getSelectedServerHealth: () => ({
      pool_size: 1,
      workers: [{ slot: 2, pid: 4242, alive: false, initialized: true, in_flight: 0 }],
    }),
    selectWorkerSlot: (key) => selected.push(key),
    setWorkerRowHover: () => {},
    jumpToFaultLogs: (slot, pid) => jumped.push({ slot, pid }),
  });

  withFakeDom(els, () => {
    globalThis.document.createElementNS = (_ns, tag) => makeSvgFake(tag);
    setState("selectedServerId", "alpha");
    renderAstrolabe({
      epoch: "1",
      isolation: { bridge_reachable: true, proxy_reachable: true },
      oauth: { clients_count: 1, tokens_count: 1, pending_count: 0 },
      servers: [{ id: "alpha", enabled: true, pool_size: 1 }],
    });
    assert.equal(workersGroup.children.length, 1);
    workersGroup.children[0].click();
    assert.deepEqual(selected, ["alpha:2"]);
    assert.deepEqual(jumped, [{ slot: 2, pid: 4242 }]);
  });
});


test("simple_logic: status, pending, host hint, and tool count labels are human-readable", () => {
  assert.deepEqual(statusMeta("ready"), { key: "ready", label: "Ready", pillClass: "is-ready", dotClass: "dot-brass" });
  assert.equal(statusMeta("waiting_auth").label, "Waiting for authorization");
  assert.equal(statusMeta("needs_action").label, "Needs attention");
  assert.equal(formatSecondsLeft(1000 + 45, 1000000), "45s");
  assert.equal(formatSecondsLeft(1000 + 180, 1000000), "3 min");
  assert.equal(pendingClientLabel({ client_name: "Gemini Web", client_id: "cid" }), "Gemini Web");
  assert.equal(hostHintText({ public_host_source: "configured", public_host: "box.tail.ts.net" }).includes("box.tail.ts.net"), true);
  assert.equal(hostHintText({ public_host_source: "tailscale_detected", detected_public_host: "det.tail.ts.net" }).includes("Detected Tailscale"), true);
  assert.equal(summarizeToolCounts([{ enabled: true }, { enabled: false }]), "2 tools · 1 enabled");
});

function collectMissingDomIds(htmlContent, jsSources) {
  const htmlIds = new Set();
  for (const m of htmlContent.matchAll(/\bid=["']([^"']+)["']/g)) {
    htmlIds.add(m[1]);
  }
  const patterns = [
    { label: "$", re: /(?<![\w$])\$\(\s*["']([^"'${}]+)["']\s*\)/g },
    { label: "document.getElementById", re: /\bdocument\.getElementById\(\s*["']([^"'${}]+)["']\s*\)/g },
    { label: "setText", re: /(?<![\w$.])setText\(\s*["']([^"'${}]+)["']\s*,/g },
    { label: "setDotClass", re: /(?<![\w$.])setDotClass\(\s*["']([^"'${}]+)["']\s*,/g },
  ];
  const missing = [];
  for (const { file, content } of jsSources) {
    for (const { label, re } of patterns) {
      for (const m of content.matchAll(re)) {
        const id = m[1];
        if (!htmlIds.has(id)) {
          missing.push(`${file}: ${label}("${id}")`);
        }
      }
    }
  }
  return missing;
}

test("wave23b: DOM-ID parity between index.html and all Admin JS literal DOM-ID lookups", () => {
  const html = fs.readFileSync(path.join(STATIC_DIR, "index.html"), "utf8");
  const jsFiles = fs.readdirSync(JS_DIR).filter((f) => f.endsWith(".js")).sort();
  const sources = [
    { file: "app.js", content: fs.readFileSync(path.join(STATIC_DIR, "app.js"), "utf8") },
    ...jsFiles.map((f) => ({ file: `js/${f}`, content: fs.readFileSync(path.join(JS_DIR, f), "utf8") })),
  ];
  const missing = collectMissingDomIds(html, sources);
  assert.deepEqual(missing, [], `Stale or missing DOM IDs referenced in JS: ${missing.join(", ")}`);

  const synthetic = collectMissingDomIds(html, [{
    file: "synthetic.js",
    content: [
      'const a = $("nonexistent-dollar-id");',
      'const b = document.getElementById("nonexistent-getbyid");',
      'setText("nonexistent-settext-id", "hello");',
      'setDotClass("nonexistent-setdot-id", "dot-brass");',
    ].join("\n"),
  }]);
  assert.deepEqual(synthetic, [
    'synthetic.js: $("nonexistent-dollar-id")',
    'synthetic.js: document.getElementById("nonexistent-getbyid")',
    'synthetic.js: setText("nonexistent-settext-id")',
    'synthetic.js: setDotClass("nonexistent-setdot-id")',
  ]);
});

function measureJsFunctions(source) {
  const lines = source.split("\n");
  const results = [];
  const fnRe = /^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z0-9_$]+)\s*\(/;
  for (let i = 0; i < lines.length; i += 1) {
    const m = lines[i].match(fnRe);
    if (!m) continue;
    const name = m[1];
    let depth = 0;
    let started = false;
    let end = i;
    for (let j = i; j < lines.length; j += 1) {
      const stripped = lines[j]
        .replace(/\/\/.*$/, "")
        .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g, '""');
      for (const ch of stripped) {
        if (ch === "{") {
          depth += 1;
          started = true;
        } else if (ch === "}") {
          depth -= 1;
        }
      }
      if (started && depth <= 0) {
        end = j;
        break;
      }
    }
    const body = lines.slice(i, end + 1).join("\n")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/\/\/.*$/gm, "")
      .replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g, '""');
    const branches = (body.match(/\b(?:if|for|while|case|catch)\b|&&|\|\||\?(?!\.)/g) || []).length;
    results.push({ name, startLine: i + 1, lines: end - i + 1, cc: 1 + branches });
  }
  return results;
}

test("wave23b: universal zero-dependency function length (<80) and CC (<=20) gate across all Admin JS modules", () => {
  const jsFiles = fs.readdirSync(JS_DIR).filter((f) => f.endsWith(".js")).sort();
  const targets = [
    { rel: "app.js", full: path.join(STATIC_DIR, "app.js") },
    ...jsFiles.map((f) => ({ rel: `js/${f}`, full: path.join(JS_DIR, f) })),
  ];
  assert.equal(targets.length, 28, `Expected 28 Admin JS modules, found ${targets.length}`);
  const violations = [];
  for (const { rel, full } of targets) {
    const src = fs.readFileSync(full, "utf8");
    const totalLines = src.split("\n").length;
    if (totalLines >= 600) {
      violations.push(`Module ${rel} exceeds 600-line ceiling: ${totalLines} lines`);
    }
    for (const fn of measureJsFunctions(src)) {
      const key = `${rel}:${fn.name}`;
      if (fn.lines >= 80 || fn.cc > 20) {
        violations.push(`Function ${key} (L${fn.startLine}) exceeds budget: ${fn.lines} lines (limit < 80), CC=${fn.cc} (limit <= 20)`);
      }
    }
  }
  assert.deepEqual(violations, [], violations.join("\n"));
});

