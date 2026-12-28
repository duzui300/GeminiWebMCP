import test from "node:test";
import assert from "node:assert/strict";

import { formatApiError } from "../../src/admin_static/js/api.js";
import { copyTextWithToast, prefersReducedMotion } from "../../src/admin_static/js/dom_utils.js";
import { synthesizeCombinedHealth } from "../../src/admin_static/js/overview.js";
import { normalizeBaseDomain, getEffectiveBaseDomain } from "../../src/admin_static/js/connect.js";
import { extractCopyableCommand } from "../../src/admin_static/js/diagnostics.js";
import { buildStarterArgsFromSchema, resetTesterServerState } from "../../src/admin_static/js/tester.js";
import { runImport, setImportCallbacks } from "../../src/admin_static/js/servers_import.js";
import { openConnectDrawer, closeConnectDrawer } from "../../src/admin_static/js/connect_drawer.js";
import { createCovenantCard, updateCovenantCard } from "../../src/admin_static/js/oauth_covenants.js";
import { reconcileWorkerRunes } from "../../src/admin_static/js/astrolabe_runes.js";
import { syncAstrolabeUnifiedStatus } from "../../src/admin_static/js/astrolabe.js";
import { renderBundlesList } from "../../src/admin_static/js/bundles.js";
import { dismissToast } from "../../src/admin_static/js/ui_helpers.js";
import { initSimpleMode } from "../../src/admin_static/js/simple.js";
import { setState, getState, resetSessionState } from "../../src/admin_static/js/state.js";

function makeClassList(initial = []) {
  const set = new Set(initial);
  return {
    add: (...cls) => cls.forEach((c) => set.add(c)),
    remove: (...cls) => cls.forEach((c) => set.delete(c)),
    contains: (c) => set.has(c),
    toggle: (c, force) => {
      if (force === undefined) {
        if (set.has(c)) { set.delete(c); return false; }
        set.add(c); return true;
      }
      if (force) { set.add(c); return true; }
      set.delete(c); return false;
    },
  };
}

function makeFakeEl(tag = "div", id = "", attrs = {}) {
  const children = [];
  const listeners = new Map();
  const attrMap = new Map(Object.entries(attrs));
  const el = {
    tagName: tag.toUpperCase(),
    id,
    className: "",
    textContent: "",
    value: "",
    disabled: false,
    inert: false,
    dataset: {},
    classList: makeClassList(),
    children,
    parentNode: null,
    appendChild(child) {
      child.parentNode = el;
      children.push(child);
      return child;
    },
    replaceChildren(...nodes) {
      children.length = 0;
      for (const n of nodes) {
        if (n && typeof n === "object") {
          n.parentNode = el;
          children.push(n);
        }
      }
    },
    remove() {
      if (el.parentNode && Array.isArray(el.parentNode.children)) {
        const idx = el.parentNode.children.indexOf(el);
        if (idx >= 0) el.parentNode.children.splice(idx, 1);
      }
    },
    setAttribute(k, v) {
      attrMap.set(k, String(v));
      if (k === "class") {
        el.className = String(v);
        el.classList = makeClassList(String(v).split(/\s+/).filter(Boolean));
      }
    },
    getAttribute(k) { return attrMap.has(k) ? attrMap.get(k) : null; },
    removeAttribute(k) { attrMap.delete(k); },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent(evt) {
      for (const fn of listeners.get(evt.type) || []) fn(evt);
    },
    focus() { el._focused = true; },
    select() {},
    setSelectionRange() {},
    contains(target) {
      if (target === el) return true;
      return children.some((c) => typeof c.contains === "function" && c.contains(target));
    },
    closest(sel) {
      if (sel === ".worker-rune" && el.classList.contains("worker-rune")) return el;
      return el.parentNode && typeof el.parentNode.closest === "function" ? el.parentNode.closest(sel) : null;
    },
    querySelectorAll(sel) {
      const out = [];
      const matches = (node) => {
        if (sel === "[data-bundle-tools-input]") return node.dataset && node.dataset.bundleToolsInput !== undefined;
        if (sel.startsWith(".")) return node.classList && node.classList.contains(sel.slice(1));
        if (sel.startsWith("[data-")) {
          const m = sel.match(/^\[data-([a-z-]+)="([^"]+)"\]$/);
          if (m) {
            const key = m[1].replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
            return node.dataset && node.dataset[key] === m[2];
          }
        }
        return false;
      };
      const walk = (node) => {
        for (const c of node.children || []) {
          if (matches(c)) out.push(c);
          walk(c);
        }
      };
      walk(el);
      return out;
    },
    querySelector(sel) {
      const all = el.querySelectorAll(sel);
      return all.length > 0 ? all[0] : null;
    },
  };
  return el;
}

function installFakeDom(elementsById = {}) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevNav = globalThis.navigator;
  const prevFetch = globalThis.fetch;
  const docListeners = new Map();
  const body = makeFakeEl("body");
  const doc = {
    body,
    activeElement: null,
    getElementById: (id) => elementsById[id] || null,
    createElement: (tag) => makeFakeEl(tag),
    createElementNS: (_ns, tag) => makeFakeEl(tag),
    createTextNode: (text) => ({ nodeType: 3, textContent: String(text) }),
    querySelectorAll: () => [],
    querySelector: () => null,
    execCommand: () => false,
    addEventListener: (type, fn) => {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    removeEventListener: (type, fn) => {
      const list = docListeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    _dispatch: (evt) => {
      for (const fn of docListeners.get(evt.type) || []) fn(evt);
    },
  };
  globalThis.document = doc;
  globalThis.window = {
    location: { origin: "http://127.0.0.1:8021" },
    matchMedia: () => ({ matches: false }),
    setTimeout,
    clearTimeout,
  };
  return {
    doc,
    restore() {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
      if (prevNav !== undefined) {
        Object.defineProperty(globalThis, "navigator", { value: prevNav, configurable: true, writable: true });
      }
      globalThis.fetch = prevFetch;
    },
  };
}

test("wave20a: synthesizeCombinedHealth aggregates active_sessions across servers", () => {
  const combined = synthesizeCombinedHealth(
    {
      a: { pool_size: 4, active_sessions: 3, workers: [{ slot: 0, alive: true }], sessions: [] },
      b: { pool_size: 2, active_sessions: 5, workers: [{ slot: 0, alive: true }], sessions: [] },
    },
    ["a", "b"]
  );
  assert.equal(combined.active_sessions, 8);
  assert.equal(combined.pool_size, 6);
  assert.equal(combined.workers.length, 2);
});

test("wave20a: formatApiError includes errors array and retry_after countdown", () => {
  const msg1 = formatApiError({
    status: 400,
    data: { error: "Validation failed", errors: ["invalid command", "missing id"] },
  });
  assert.ok(msg1.includes("Validation failed"));
  assert.ok(msg1.includes("invalid command; missing id"));

  const msg2 = formatApiError({
    status: 429,
    data: { error: "Too many login attempts", retry_after: 42 },
  });
  assert.ok(msg2.includes("Too many login attempts"));
  assert.ok(msg2.includes("Retry in 42s."));
});

test("wave20a: normalizeBaseDomain and getEffectiveBaseDomain strip schemes, paths, ports, and slashes", () => {
  assert.equal(normalizeBaseDomain("https://MCP.Example.com:8443/mcp/default/"), "mcp.example.com");
  assert.equal(normalizeBaseDomain("  http://box.tail.ts.net/foo  "), "box.tail.ts.net");
  assert.equal(normalizeBaseDomain("mcp.example.com///"), "mcp.example.com");

  resetSessionState();
  setState("customBaseDomain", "https://sub.example.org:443/path/");
  assert.equal(getEffectiveBaseDomain(), "sub.example.org");
});

test("wave20a: diagnostics extractCopyableCommand filters URLs, paths, vars, and alternatives across doctor_pkg remediations", () => {
  // Representative doctor_pkg strings with URLs, bare paths, variable names, and incomplete commands
  assert.equal(
    extractCopyableCommand("Verify `tailscale funnel status` forwards to `http://127.0.0.1:8021`."),
    "tailscale funnel status"
  );
  assert.equal(
    extractCopyableCommand("Set `MCP_PUBLIC_HOST` in `~/.config/mcp-auth-proxy/env`."),
    ""
  );
  assert.equal(
    extractCopyableCommand("Verify port 8030 is serving `src/admin.py`."),
    ""
  );
  assert.equal(
    extractCopyableCommand("Install npm/npx alongside Node.js >= 20 and ensure `npx` is on PATH."),
    ""
  );
  assert.equal(
    extractCopyableCommand(
      "Run `chmod 700 /tmp/conf` and `chmod 600` on secret/config files (owner_code, bridge_token)."
    ),
    "chmod 700 /tmp/conf"
  );
  assert.equal(
    extractCopyableCommand(
      "Set MCP_PUBLIC_HOST to a bare hostname without scheme, path, or whitespace (e.g. my-box.tailnet.ts.net)."
    ),
    ""
  );
  assert.equal(
    extractCopyableCommand(
      "Inspect with `systemctl --user status gemini-web-mcp-bridge.service gemini-web-mcp-proxy.service gemini-web-mcp-admin.service`."
    ),
    "systemctl --user status gemini-web-mcp-bridge.service gemini-web-mcp-proxy.service gemini-web-mcp-admin.service"
  );
  assert.equal(
    extractCopyableCommand("Inspect with `launchctl list | grep com.mcp` and check service logs."),
    "launchctl list | grep com.mcp"
  );
  assert.equal(
    extractCopyableCommand(
      "Inspect Task Scheduler or run `Get-ScheduledTask -TaskName DesktopCommanderBridge,McpAuthProxy,McpAdminGui`."
    ),
    "Get-ScheduledTask -TaskName DesktopCommanderBridge,McpAuthProxy,McpAdminGui"
  );
  assert.equal(
    extractCopyableCommand(
      'Harden NTFS ACLs with `icacls "/conf" /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"` and remove broad local principals.'
    ),
    'icacls "/conf" /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"'
  );

  // Alternatives ("or") must NOT be joined with &&
  assert.equal(
    extractCopyableCommand("Start the server with `python3 src/bridge.py` or `python3 src/server.py`."),
    "python3 src/bridge.py"
  );

  // Explicit sequential commands ("and" / "and then") ARE joined with &&
  assert.equal(
    extractCopyableCommand("Run `chmod 700 /tmp/conf` and `chmod 600 /tmp/conf/owner_code`."),
    "chmod 700 /tmp/conf && chmod 600 /tmp/conf/owner_code"
  );
  assert.equal(
    extractCopyableCommand("Run `python3 src/bridge.py` and then `python3 src/server.py`."),
    "python3 src/bridge.py && python3 src/server.py"
  );

  // Plain command vs plain prose
  assert.equal(
    extractCopyableCommand("python3 src/admin.py --port 8021"),
    "python3 src/admin.py --port 8021"
  );
  assert.equal(
    extractCopyableCommand("Configure your firewall to allow HTTPS traffic."),
    ""
  );
});

test("wave20a: initSimpleMode with persisted advanced mode synchronizes initial tab activator to workers", () => {
  resetSessionState();
  const advConsole = makeFakeEl("div", "advanced-console");
  advConsole.classList.add("hidden");
  const modeToggle = makeFakeEl("button", "mode-toggle-btn");
  const env = installFakeDom({
    "advanced-console": advConsole,
    "mode-toggle-btn": modeToggle,
  });
  globalThis.window.localStorage = {
    getItem: (k) => (k === "astrolabe_mode" ? "advanced" : null),
    setItem: () => {},
  };
  globalThis.window.addEventListener = () => {};
  globalThis.window.requestAnimationFrame = () => {};
  try {
    const activated = [];
    initSimpleMode({ activateTab: (tab) => activated.push(tab) });
    assert.equal(getState("simpleMode"), false);
    assert.equal(advConsole.classList.contains("hidden"), false);
    assert.deepEqual(activated, ["workers"]);
  } finally {
    env.restore();
  }
});

test("wave20a: tester buildStarterArgsFromSchema handles unions, array types, const, allOf, and implicit objects", () => {
  const schema = {
    required: ["nullableStr", "unionVal", "oneOfVal", "mergedObj", "implicitObj"],
    properties: {
      nullableStr: { type: ["string", "null"] },
      unionVal: { anyOf: [{ type: "null" }, { type: "integer" }] },
      oneOfVal: { oneOf: [{ const: "fixed_token" }, { type: "string" }] },
      mergedObj: { allOf: [{ properties: { a: { type: "boolean" } } }, { properties: { b: { type: "number" } } }] },
      implicitObj: { properties: { nested: { type: "string", default: "ok" } } },
    },
  };
  const starter = buildStarterArgsFromSchema(schema);
  assert.equal(starter.nullableStr, "");
  assert.equal(starter.unionVal, 0);
  assert.equal(starter.oneOfVal, "fixed_token");
  assert.deepEqual(starter.mergedObj, { a: false, b: 0 });
  assert.deepEqual(starter.implicitObj, { nested: "ok" });
});

test("wave20a: resetTesterServerState clears timeline, payloads, hints, cleanup badge, and disables copy buttons", () => {
  resetSessionState();
  setState("testResult", { steps: [{ name: "init" }], session_cleaned: true });
  setState("discoveredTools", [{ name: "t1" }]);

  const els = {
    "tester-tool-select": makeFakeEl("select", "tester-tool-select"),
    "tester-tool-args": makeFakeEl("textarea", "tester-tool-args"),
    "tester-tool-schema": makeFakeEl("div", "tester-tool-schema"),
    "btn-reset-tool-args": makeFakeEl("button", "btn-reset-tool-args"),
    "tester-confirm-call": makeFakeEl("input", "tester-confirm-call"),
    "tester-steps-list": makeFakeEl("div", "tester-steps-list"),
    "tester-inspector-body": makeFakeEl("pre", "tester-inspector-body"),
    "tester-hint-banner": makeFakeEl("div", "tester-hint-banner"),
    "tester-cleanup-badge": makeFakeEl("span", "tester-cleanup-badge"),
    "btn-copy-curl": makeFakeEl("button", "btn-copy-curl"),
    "btn-copy-trace": makeFakeEl("button", "btn-copy-trace"),
  };
  els["tester-confirm-call"].checked = true;
  els["tester-hint-banner"].textContent = "stale hint";
  els["btn-copy-curl"].disabled = false;
  els["btn-copy-trace"].disabled = false;

  const env = installFakeDom(els);
  try {
    resetTesterServerState();
    assert.equal(getState("testResult"), null);
    assert.equal(els["tester-confirm-call"].checked, false);
    assert.equal(els["tester-hint-banner"].textContent, "");
    assert.equal(els["tester-hint-banner"].classList.contains("hidden"), true);
    assert.equal(els["tester-cleanup-badge"].classList.contains("hidden"), true);
    assert.equal(els["btn-copy-curl"].disabled, true);
    assert.equal(els["btn-copy-trace"].disabled, true);
  } finally {
    env.restore();
  }
});

test("wave20a: servers_import rejects array mcpServers and clears stale diff on HTTP 400", async () => {
  const els = {
    "import-json-input": makeFakeEl("textarea", "import-json-input"),
    "import-mode": makeFakeEl("select", "import-mode"),
    "import-confirm-replace": makeFakeEl("input", "import-confirm-replace"),
    "import-result": makeFakeEl("div", "import-result"),
    "import-error-list": makeFakeEl("div", "import-error-list"),
    "import-json-status": makeFakeEl("div", "import-json-status"),
    "import-server-count": makeFakeEl("span", "import-server-count"),
    "import-diff-summary": makeFakeEl("span", "import-diff-summary"),
    "import-diff-rows": makeFakeEl("div", "import-diff-rows"),
    "import-renamed-section": makeFakeEl("div", "import-renamed-section"),
    "import-renamed-list": makeFakeEl("div", "import-renamed-list"),
    "import-warnings-section": makeFakeEl("div", "import-warnings-section"),
    "import-warnings-list": makeFakeEl("div", "import-warnings-list"),
    "import-replace-guard": makeFakeEl("div", "import-replace-guard"),
    "import-replace-guard-msg": makeFakeEl("div", "import-replace-guard-msg"),
    "btn-import-preview": makeFakeEl("button", "btn-import-preview"),
    "btn-import-apply": makeFakeEl("button", "btn-import-apply"),
    "btn-import-confirm-apply": makeFakeEl("button", "btn-import-confirm-apply"),
    "global-toast": makeFakeEl("div", "global-toast"),
    "global-toast-msg": makeFakeEl("span", "global-toast-msg"),
  };
  els["import-mode"].value = "merge";
  els["import-diff-rows"].appendChild(makeFakeEl("div"));
  els["btn-import-apply"].disabled = false;

  const env = installFakeDom(els);
  try {
    setImportCallbacks({ loadServers: async () => {}, showReloadBanner: () => {} });
    els["import-json-input"].value = JSON.stringify({ mcpServers: [] });
    await runImport(true);
    assert.ok(els["import-json-status"].textContent.includes("object"));
    assert.equal(els["btn-import-apply"].disabled, true);

    // Now simulate HTTP 400 from backend
    els["import-json-input"].value = JSON.stringify({ mcpServers: { bad: { command: "" } } });
    els["import-diff-rows"].appendChild(makeFakeEl("div"));
    els["btn-import-apply"].disabled = false;
    globalThis.fetch = async () => ({
      ok: false,
      status: 400,
      headers: { get: () => "application/json" },
      json: async () => ({ error: "Invalid server entry", errors: ["bad.command is required"] }),
    });
    await runImport(true);
    const errTexts = els["import-error-list"].children.map((c) => c.textContent).join(" ");
    assert.ok(
      errTexts.includes("bad.command is required") ||
      els["import-result"].textContent.includes("bad.command is required")
    );
    assert.equal(els["btn-import-apply"].disabled, true);
  } finally {
    dismissToast();
    env.restore();
  }
});

test("wave20a: dom_utils copyTextWithToast uses execCommand fallback and shows clean error toast on total failure", async () => {
  const els = {
    "global-toast": makeFakeEl("div", "global-toast"),
    "global-toast-msg": makeFakeEl("span", "global-toast-msg"),
  };
  const env = installFakeDom(els);
  try {
    Object.defineProperty(globalThis, "navigator", {
      value: { clipboard: { writeText: async () => { throw new Error("not allowed"); } } },
      configurable: true,
      writable: true,
    });
    env.doc.execCommand = (cmd) => cmd === "copy";
    await copyTextWithToast("hello-url", "URL");
    assert.equal(els["global-toast-msg"].textContent, "Copied URL");
    assert.equal(els["global-toast"].classList.contains("is-error"), false);

    env.doc.execCommand = () => false;
    await copyTextWithToast("hello-url", "URL");
    assert.ok(els["global-toast-msg"].textContent.includes("Unable to copy URL"));
    assert.equal(els["global-toast"].classList.contains("is-error"), true);
  } finally {
    dismissToast();
    env.restore();
  }
});

test("wave20a: prefersReducedMotion reads window.matchMedia safely", () => {
  const env = installFakeDom({});
  try {
    globalThis.window.matchMedia = () => ({ matches: true });
    assert.equal(prefersReducedMotion(), true);
    globalThis.window.matchMedia = () => ({ matches: false });
    assert.equal(prefersReducedMotion(), false);
  } finally {
    env.restore();
  }
});

test("wave20a: connect_drawer sets inert on #app-shell and displays disabled server warning", async () => {
  resetSessionState();
  setState("overview", { servers: { disabled_srv: { enabled: false } } });
  const appShell = makeFakeEl("div", "app-shell");
  const drawer = makeFakeEl("aside", "connect-drawer");
  const backdrop = makeFakeEl("div", "connect-drawer-backdrop");
  const warning = makeFakeEl("div", "connect-drawer-warning-banner");
  warning.classList.add("hidden");
  const els = {
    "app-shell": appShell,
    "connect-drawer": drawer,
    "connect-drawer-backdrop": backdrop,
    "connect-drawer-title": makeFakeEl("h3", "connect-drawer-title"),
    "connect-drawer-kind-badge": makeFakeEl("span", "connect-drawer-kind-badge"),
    "connect-drawer-server": makeFakeEl("div", "connect-drawer-server"),
    "connect-drawer-members": makeFakeEl("div", "connect-drawer-members"),
    "connect-drawer-host-banner": makeFakeEl("div", "connect-drawer-host-banner"),
    "connect-drawer-warning-banner": warning,
    "connect-drawer-tabs": makeFakeEl("div", "connect-drawer-tabs"),
    "connect-drawer-client-label": makeFakeEl("span", "connect-drawer-client-label"),
    "connect-drawer-code": makeFakeEl("pre", "connect-drawer-code"),
    "connect-drawer-cli": makeFakeEl("code", "connect-drawer-cli"),
  };
  const env = installFakeDom(els);
  try {
    globalThis.fetch = async () => ({
      ok: true,
      status: 200,
      headers: { get: () => "application/json" },
      json: async () => ({
        server_id: "disabled_srv",
        enabled: false,
        warning: "Server is disabled and will return HTTP 503.",
        endpoint_path: "/mcp/disabled_srv",
        public_host_configured: true,
        clients: [{ id: "gemini", label: "Gemini", url: "http://127.0.0.1:8020/mcp/disabled_srv", snippet: "{}" }],
      }),
    });
    await openConnectDrawer("disabled_srv", { kind: "server" });
    assert.equal(appShell.getAttribute("inert"), "");
    assert.equal(warning.classList.contains("hidden"), false);
    assert.ok(warning.textContent.includes("disabled"));

    closeConnectDrawer();
    assert.equal(appShell.getAttribute("inert"), null);
  } finally {
    env.restore();
  }
});

test("wave20a: oauth_covenants displays parsed redirect host visibly without hover", () => {
  resetSessionState();
  const env = installFakeDom({});
  try {
    const req = {
      request_id: "req-1",
      client_name: "Gemini Web",
      client_id: "cid-1",
      redirect_uri: "https://gemini.google.com/callback?x=1",
      resource: "https://box.tail.ts.net/mcp",
      scope: "mcp:read",
      expires_at: Math.floor(Date.now() / 1000) + 180,
    };
    const card = createCovenantCard(req, () => {});
    updateCovenantCard(card, req);
    const texts = [];
    const walk = (n) => {
      if (n.textContent) texts.push(n.textContent);
      for (const c of n.children || []) walk(c);
    };
    walk(card);
    assert.ok(texts.some((t) => t.includes("gemini.google.com")), `Expected visible host in ${JSON.stringify(texts)}`);
  } finally {
    env.restore();
  }
});

test("wave20a: astrolabe_runes places compact labels outward and dismisses popover on outside pointerdown", () => {
  const runesGroup = makeFakeEl("g", "svg-worker-runes");
  const popover = makeFakeEl("div", "astrolabe-rune-popover");
  popover.classList.add("hidden");
  const env = installFakeDom({
    "svg-worker-runes": runesGroup,
    "astrolabe-rune-popover": popover,
    "rune-popover-slot": makeFakeEl("span", "rune-popover-slot"),
    "rune-popover-status": makeFakeEl("span", "rune-popover-status"),
    "rune-popover-pid": makeFakeEl("span", "rune-popover-pid"),
    "rune-popover-inflight": makeFakeEl("span", "rune-popover-inflight"),
    "rune-popover-streams": makeFakeEl("span", "rune-popover-streams"),
  });
  try {
    // 10 workers triggers compact mode (> 8)
    const workers = Array.from({ length: 10 }, (_, i) => ({ slot: i, alive: true, busy: false }));
    reconcileWorkerRunes(runesGroup, { iso: "shared", srvHealth: { workers, pool_size: 10 }, ov: {} });
    assert.equal(runesGroup.children.length, 10);
    // Check first worker's label is placed outward beyond rune radius (r > 134)
    const firstGroup = runesGroup.children[0];
    const labelNode = firstGroup.children.find((c) => c.tagName === "TEXT");
    const lx = Number(labelNode.getAttribute("x"));
    const ly = Number(labelNode.getAttribute("y"));
    const dist = Math.hypot(lx - 210, ly - 210);
    assert.ok(dist > 134, `Expected outward label radius > 134, got ${dist.toFixed(1)}`);

    // Hovering/focusing a rune opens popover and registers outside pointerdown dismiss
    firstGroup.dispatchEvent({ type: "mouseenter" });
    assert.equal(popover.classList.contains("hidden"), false);
    env.doc._dispatch({ type: "pointerdown", target: makeFakeEl("div") });
    assert.equal(popover.classList.contains("hidden"), true);
  } finally {
    env.restore();
  }
});

test("wave20a: syncAstrolabeUnifiedStatus toggles unified status classes on #astrolabe-svg", () => {
  const svg = makeFakeEl("svg", "astrolabe-svg");
  const env = installFakeDom({ "astrolabe-svg": svg });
  try {
    syncAstrolabeUnifiedStatus("waiting_auth");
    assert.equal(svg.classList.contains("is-status-waiting"), true);
    assert.equal(svg.classList.contains("is-status-ready"), false);

    syncAstrolabeUnifiedStatus("needs_action");
    assert.equal(svg.classList.contains("is-status-needs-action"), true);
    assert.equal(svg.classList.contains("is-status-waiting"), false);

    syncAstrolabeUnifiedStatus("ready");
    assert.equal(svg.classList.contains("is-status-ready"), true);
    assert.equal(svg.classList.contains("is-status-needs-action"), false);
  } finally {
    env.restore();
  }
});

test("wave20a: bundles renderBundlesList preserves unsaved tool filter drafts across re-render", () => {
  resetSessionState();
  setState("overview", { servers: { alpha: { enabled: true } } });
  const list = makeFakeEl("div", "bundles-list");
  const draftInput = makeFakeEl("input");
  draftInput.dataset.bundleToolsInput = "dev";
  draftInput.value = "tool_a, tool_b";
  list.appendChild(draftInput);

  const env = installFakeDom({ "bundles-list": list });
  try {
    renderBundlesList([
      { id: "dev", servers: ["alpha"], include_tools: [], host_alias: "dev", endpoint_path: "/mcp/bundle/dev" },
    ]);
    const renderedInputs = list.querySelectorAll("[data-bundle-tools-input]");
    assert.equal(renderedInputs.length, 1);
    assert.equal(renderedInputs[0].value, "tool_a, tool_b");
  } finally {
    env.restore();
  }
});
