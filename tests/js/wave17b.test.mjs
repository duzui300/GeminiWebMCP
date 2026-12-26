import test from "node:test";
import assert from "node:assert/strict";

import { state, setState, resetSessionState } from "../../src/admin_static/js/state.js";
import { dismissToast } from "../../src/admin_static/js/ui_helpers.js";
import {
  saveBundleForm,
  deleteBundle,
  renderBundlesList,
} from "../../src/admin_static/js/bundles.js";
import {
  setReloadBannerCallback,
  setServersReloadCallback,
  renderGeminiConnectPanel,
  showGeminiConflictWarning,
} from "../../src/admin_static/js/connect.js";
import { renderConnectDrawerContent } from "../../src/admin_static/js/connect_drawer.js";
import { renderServersList } from "../../src/admin_static/js/servers.js";
import { renderTopBar } from "../../src/admin_static/js/overview.js";
import { renderAstrolabe } from "../../src/admin_static/js/astrolabe.js";

function makeClassList(initial = []) {
  const classes = new Set(initial);
  return {
    add(...cls) { cls.forEach((c) => classes.add(c)); },
    remove(...cls) { cls.forEach((c) => classes.delete(c)); },
    toggle(c, force) {
      if (force === undefined) {
        if (classes.has(c)) classes.delete(c);
        else classes.add(c);
      } else if (force) classes.add(c);
      else classes.delete(c);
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
    disabled: false,
    title: "",
    className: initialClasses.join(" "),
    dataset: {},
    children: [],
    classList: makeClassList(initialClasses),
    setAttribute(k, v) {
      const val = String(v);
      attrs.set(k, val);
      if (k === "class") {
        this.className = val;
      }
    },
    getAttribute(k) { return attrs.get(k); },
    removeAttribute(k) { attrs.delete(k); },
    appendChild(child) {
      this.children.push(child);
      return child;
    },
    insertBefore(child, ref) {
      const idx = ref ? this.children.indexOf(ref) : -1;
      if (idx >= 0) this.children.splice(idx, 0, child);
      else this.children.push(child);
      return child;
    },
    remove() {},
    scrollIntoView() {},
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    },
    querySelectorAll(sel) {
      const results = [];
      const match = (node) => {
        if (!node) return false;
        if (sel.startsWith(".")) {
          const cls = sel.slice(1);
          const names = String(node.className || "").split(/\s+/);
          return names.includes(cls) || (node.classList && node.classList.contains(cls));
        }
        if (sel.startsWith("[") && sel.endsWith("]")) {
          const attr = sel.slice(1, -1);
          return node.getAttribute && node.getAttribute(attr) !== undefined;
        }
        return String(node.tagName || "").toLowerCase() === sel.toLowerCase();
      };
      const walk = (node) => {
        for (const child of node.children || []) {
          if (match(child)) results.push(child);
          walk(child);
        }
      };
      walk(this);
      return results;
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent(type, evt = {}) {
      (listeners.get(type) || []).forEach((fn) => fn(evt));
    },
    click() {
      this.dispatchEvent("click", { preventDefault() {} });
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

function withFakeDom(elementsMap, fn, { queryAllOverride = null } = {}) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  globalThis.window = {
    matchMedia() { return { matches: true }; },
    requestAnimationFrame(cb) { cb(); },
    setTimeout() { return 1; },
    clearTimeout() {},
  };
  globalThis.document = {
    activeElement: null,
    addEventListener() {},
    getElementById(id) { return elementsMap.get(id) || null; },
    createElement(tag) { return makeFakeElement(tag); },
    createElementNS(_ns, tag) { return makeFakeElement(tag); },
    querySelectorAll(sel) {
      if (queryAllOverride) {
        const res = queryAllOverride(sel);
        if (res) return res;
      }
      return [];
    },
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

// ---------------------------------------------------------------------------
// Part 1: Virtual Bundle Save & Delete Crash Fix
// ---------------------------------------------------------------------------

test("bundles: saveBundleForm and deleteBundle succeed with and without reloadBannerCallback", async () => {
  resetSessionState();
  const prevFetch = globalThis.fetch;

  const makeBundleDom = () => new Map([
    ["bundle-form-error", makeFakeElement("div", ["hidden"])],
    ["bundle-form-title", makeFakeElement("h4")],
    ["bundle-form-mode-badge", makeFakeElement("span")],
    ["bundle-id", Object.assign(makeFakeElement("input"), { value: "dev-kit" })],
    ["bundle-description", Object.assign(makeFakeElement("input"), { value: "Dev tools" })],
    ["bundle-host-alias", Object.assign(makeFakeElement("input"), { value: "dev-kit" })],
    ["bundle-scopes", Object.assign(makeFakeElement("input"), { value: "mcp:read" })],
    ["bundle-tools-editor", makeFakeElement("div")],
    ["bundle-members-list", makeFakeElement("div")],
    ["global-toast", makeFakeElement("div", ["hidden"])],
    ["global-toast-msg", makeFakeElement("span")],
  ]);

  try {
    for (const registerBanner of [false, true]) {
      resetSessionState();
      setState("serversData", { servers: [{ id: "alpha", enabled: true }], bundles: [] });
      const els = makeBundleDom();
      const bannerCalls = [];
      let serversReloaded = 0;

      setReloadBannerCallback(
        registerBanner ? (info, prefix) => bannerCalls.push({ info, prefix }) : null
      );
      setServersReloadCallback(async () => { serversReloaded += 1; });

      globalThis.fetch = async (url, opts) => {
        if (url === "/api/overview") {
          return { ok: false, status: 204, async json() { return null; } };
        }
        return {
          ok: true,
          status: opts && opts.method === "POST" ? 201 : 200,
          async json() {
            return { ok: true, reload: { reloaded: true, servers: ["alpha"] } };
          },
        };
      };

      const checkedBoxes = [{ value: "alpha" }];
      await withFakeDom(
        els,
        async () => {
          await saveBundleForm({ preventDefault() {} });
          assert.equal(els.get("global-toast-msg").textContent, "Bundle dev-kit created");
          assert.equal(els.get("bundle-id").value, "");
          assert.equal(els.get("bundle-form-mode-badge").textContent, "CREATE");
          assert.equal(serversReloaded, 1);
          assert.equal(bannerCalls.length, registerBanner ? 1 : 0);

          await deleteBundle("dev-kit");
          assert.equal(els.get("global-toast-msg").textContent, "Deleted bundle /mcp/dev-kit");
          assert.equal(serversReloaded, 2);
          assert.equal(bannerCalls.length, registerBanner ? 2 : 0);
          dismissToast();
        },
        {
          queryAllOverride(sel) {
            if (sel === ".bundle-member-checkbox:checked") return checkedBoxes;
            return null;
          },
        }
      );
    }
  } finally {
    setReloadBannerCallback(null);
    setServersReloadCallback(null);
    globalThis.fetch = prevFetch;
  }
});

// ---------------------------------------------------------------------------
// Part 2: Astrolabe Popover is-fault & Fault Click Navigation
// ---------------------------------------------------------------------------

test("astrolabe: popover toggles is-fault on faulted/offline runes and fault click navigates to logs", () => {
  resetSessionState();
  const pop = makeFakeElement("div", ["astrolabe-rune-popover", "hidden"]);
  const workersGroup = makeFakeElement("g");
  const els = new Map([
    ["svg-degree-ticks", makeFakeElement("g")],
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
    ["astrolabe-rune-popover", pop],
    ["rune-popover-slot", makeFakeElement("span")],
    ["rune-popover-status", makeFakeElement("span")],
    ["rune-popover-pid", makeFakeElement("span")],
    ["rune-popover-inflight", makeFakeElement("span")],
    ["rune-popover-streams", makeFakeElement("span")],
    ["kpi-sessions", makeFakeElement("div")],
    ["kpi-capacity", makeFakeElement("div")],
    ["kpi-polling", makeFakeElement("div")],
    ["log-level-filter", makeFakeElement("select")],
    ["log-search-input", makeFakeElement("input")],
    ["wire-log-stream", makeFakeElement("div")],
    ["global-toast", makeFakeElement("div", ["hidden"])],
    ["global-toast-msg", makeFakeElement("span")],
  ]);

  const ov = {
    epoch: "1",
    default_server: "alpha",
    isolation: { bridge_reachable: true, proxy_reachable: true, bridge_bind: "127.0.0.1:8010", proxy_bind: "127.0.0.1:8020" },
    oauth: { clients_count: 1, tokens_count: 1, pending_count: 0 },
    servers: [{ id: "alpha", enabled: true, pool_size: 2 }],
    bridge: {
      default_server: "alpha",
      servers: {
        alpha: {
          pool_size: 2,
          workers: [
            { slot: 0, pid: 1001, alive: true, initialized: true, in_flight: 0 },
            { slot: 1, pid: 1002, alive: false, initialized: true, in_flight: 0 },
          ],
        },
      },
    },
  };

  setState("selectedServerId", "alpha");
  withFakeDom(els, () => {
    renderAstrolabe(ov);
    assert.equal(workersGroup.children.length, 2);
    const healthyRune = workersGroup.children[0];
    const faultRune = workersGroup.children[1];

    // Focus fault rune -> popover gets is-fault
    faultRune.dispatchEvent("focus");
    assert.equal(pop.classList.contains("hidden"), false);
    assert.equal(pop.classList.contains("is-fault"), true);

    // Click fault rune -> jumps to fault logs without ReferenceError
    assert.doesNotThrow(() => faultRune.click());
    assert.equal(state.logService, "bridge");
    assert.equal(state.logLevel, "ERROR");

    // Focus healthy rune -> clears is-fault immediately
    healthyRune.dispatchEvent("focus");
    assert.equal(pop.classList.contains("is-fault"), false);

    // Offline bridge -> rune has is-fault class but dataset.fault === "0" (no log jump on click)
    setState("logService", "all");
    setState("logLevel", "ALL");
    const offlineOv = {
      ...ov,
      isolation: { ...ov.isolation, bridge_reachable: false },
    };
    renderAstrolabe(offlineOv);
    const offlineRune = workersGroup.children[0];
    assert.equal(offlineRune.dataset.fault, "0");
    assert.equal(offlineRune.classList.contains("is-fault"), true);
    offlineRune.dispatchEvent("focus");
    assert.equal(pop.classList.contains("is-fault"), true);
    offlineRune.click();
    assert.equal(state.logService, "all");
    dismissToast();
  });
});

// ---------------------------------------------------------------------------
// Part 3: Subdomain Copy URLs, Disabled Bundles, & Resolved Aggregate Mode
// ---------------------------------------------------------------------------

test("servers & connect: subdomain Copy URL suppresses conflict warning and inactive aggregate adapts guidance", async () => {
  resetSessionState();
  const copied = [];
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      clipboard: {
        async writeText(text) { copied.push(text); },
      },
    },
  });

  const els = new Map([
    ["servers-list", makeFakeElement("div")],
    ["gemini-conflict-warning", makeFakeElement("div", ["conflict-banner", "hidden"])],
    ["gemini-conflict-msg", makeFakeElement("p")],
    ["btn-conflict-copy-aggregated", makeFakeElement("button")],
    ["global-toast", makeFakeElement("div", ["hidden"])],
    ["global-toast-msg", makeFakeElement("span")],
  ]);

  const data = {
    enabled_count: 2,
    aggregate_mode: "default",
    aggregate_active: false,
    servers: [
      {
        id: "alpha",
        enabled: true,
        command: "python3",
        args: [],
        pool_size: 4,
        endpoint_path: "/mcp/alpha",
        public_url: "https://mcp.example.com/mcp/alpha",
        subdomain_url: "https://alpha.mcp.example.com/mcp",
      },
      {
        id: "beta",
        enabled: true,
        command: "python3",
        args: [],
        pool_size: 4,
        endpoint_path: "/mcp/beta",
        public_url: "https://mcp.example.com/mcp/beta",
        subdomain_url: "",
      },
    ],
  };

  setState("serversData", data);
  await withFakeDom(els, async () => {
    renderServersList(data);
    const items = els.get("servers-list").children;
    assert.equal(items.length, 2);

    // Server with subdomain_url copies subdomain_url and does NOT show conflict warning
    const alphaCopy = items[0].querySelectorAll("button").find((b) => b.textContent === "Copy URL");
    alphaCopy.click();
    await Promise.resolve();
    assert.equal(copied[0], "https://alpha.mcp.example.com/mcp");
    assert.equal(els.get("gemini-conflict-warning").classList.contains("hidden"), true);

    // Server without subdomain_url copies public_url and DOES show conflict warning with inactive-aggregate guidance
    const betaCopy = items[1].querySelectorAll("button").find((b) => b.textContent === "Copy URL");
    betaCopy.click();
    await Promise.resolve();
    assert.equal(copied[1], "https://mcp.example.com/mcp/beta");
    assert.equal(els.get("gemini-conflict-warning").classList.contains("hidden"), false);
    assert.ok(els.get("gemini-conflict-msg").textContent.includes("Virtual Bundle or dedicated Subdomains"));
    assert.equal(els.get("btn-conflict-copy-aggregated").classList.contains("hidden"), true);

    // Active aggregate mode shows Aggregated /mcp option and button
    showGeminiConflictWarning("beta", { ...data, aggregate_active: true, aggregate_mode: "aggregated" });
    assert.ok(els.get("gemini-conflict-msg").textContent.includes("use Aggregated /mcp"));
    assert.equal(els.get("btn-conflict-copy-aggregated").classList.contains("hidden"), false);
    dismissToast();
  });
});

test("bundles, connect, & connect_drawer: disabled bundle badges and warning banner with graceful fallback", () => {
  resetSessionState();
  const els = new Map([
    ["bundles-list", makeFakeElement("div")],
    ["bundle-members-list", makeFakeElement("div")],
    ["bundle-tools-editor", makeFakeElement("div")],
    ["connect-aggregated-url", makeFakeElement("code")],
    ["connect-aggregated-meta", makeFakeElement("div")],
    ["connect-aggregated-inactive-banner", makeFakeElement("div", ["banner", "is-error", "hidden"])],
    ["connect-bundles-urls", makeFakeElement("div")],
    ["connect-subdomains-urls", makeFakeElement("div")],
    ["connect-drawer-kind-badge", makeFakeElement("span", ["hidden"])],
    ["connect-drawer-server", makeFakeElement("div")],
    ["connect-drawer-members", makeFakeElement("div", ["hidden"])],
    ["connect-drawer-host-banner", makeFakeElement("div", ["hidden"])],
    ["connect-drawer-warning-banner", makeFakeElement("div", ["banner", "is-error", "hidden"])],
    ["connect-drawer-tabs", makeFakeElement("div")],
    ["connect-drawer-panel", makeFakeElement("div")],
    ["connect-drawer-client-label", makeFakeElement("span")],
    ["connect-drawer-code", makeFakeElement("pre")],
    ["connect-drawer-cli", makeFakeElement("code")],
  ]);

  const data = {
    enabled_count: 1,
    aggregate_mode: "auto",
    effective_aggregate_mode: "default",
    aggregate_active: false,
    public_host: "mcp.example.com",
    servers: [{ id: "off_srv", enabled: false }],
    bundles: [
      {
        id: "off_pack",
        endpoint_path: "/mcp/off_pack",
        public_url: "https://mcp.example.com/mcp/off_pack",
        servers: ["off_srv"],
        has_enabled_member: false,
        description: "Offline pack",
      },
      {
        id: "ok_pack",
        endpoint_path: "/mcp/ok_pack",
        subdomain_url: "https://ok-pack.mcp.example.com/mcp",
        public_url: "https://mcp.example.com/mcp/ok_pack",
        servers: ["alpha"],
        // has_enabled_member omitted (undefined) -> defaults to enabled
      },
    ],
  };

  withFakeDom(els, () => {
    renderBundlesList(data);
    const bundleItems = els.get("bundles-list").children;
    assert.equal(bundleItems.length, 2);
    const offTitlePills = bundleItems[0].querySelectorAll("span").filter((s) => s.textContent === "DISABLED");
    assert.equal(offTitlePills.length, 1);
    assert.equal(offTitlePills[0].className, "state-pill is-error");
    assert.ok(bundleItems[0].children[0].children[1].textContent.includes("no enabled member servers"));

    const okTitlePills = bundleItems[1].querySelectorAll("span").filter((s) => s.textContent === "DISABLED");
    assert.equal(okTitlePills.length, 0);

    // Connect panel: inactive aggregate banner + disabled bundle badge + subdomain URL for ok_pack
    renderGeminiConnectPanel(data);
    assert.ok(els.get("connect-aggregated-meta").textContent.includes("aggregate_mode=default"));
    assert.equal(els.get("connect-aggregated-inactive-banner").classList.contains("hidden"), false);

    const connectBundleRows = els.get("connect-bundles-urls").children;
    assert.equal(connectBundleRows.length, 2);
    const offConnectPills = connectBundleRows[0].querySelectorAll("span").filter((s) => s.textContent === "DISABLED");
    assert.equal(offConnectPills.length, 1);
    assert.ok(connectBundleRows[0].children[0].children[2].textContent.includes("no member servers are enabled"));
    assert.equal(connectBundleRows[1].querySelectorAll("code")[0].textContent, "https://ok-pack.mcp.example.com/mcp");

    // Connect drawer: disabled bundle shows warning banner
    setState("connectDrawerData", {
      kind: "bundle",
      endpoint_path: "/mcp/off_pack",
      primary_url: "https://mcp.example.com/mcp/off_pack",
      public_host_configured: true,
      has_enabled_member: false,
      warning: "Bundle off_pack has no enabled member servers.",
      clients: [{ id: "gemini_web", label: "Gemini Web", snippet: "https://mcp.example.com/mcp/off_pack" }],
    });
    renderConnectDrawerContent();
    assert.equal(els.get("connect-drawer-warning-banner").classList.contains("hidden"), false);
    assert.equal(els.get("connect-drawer-warning-banner").textContent, "Bundle off_pack has no enabled member servers.");

    // Connect drawer: healthy / undefined has_enabled_member hides warning banner
    setState("connectDrawerData", {
      kind: "bundle",
      endpoint_path: "/mcp/ok_pack",
      primary_url: "https://ok-pack.mcp.example.com/mcp",
      public_host_configured: true,
      clients: [{ id: "gemini_web", label: "Gemini Web", snippet: "https://ok-pack.mcp.example.com/mcp" }],
    });
    renderConnectDrawerContent();
    assert.equal(els.get("connect-drawer-warning-banner").classList.contains("hidden"), true);
  });
});

test("overview: renderTopBar hides __aggregate__ when aggregate_active is false or aggregate_mode is default", () => {
  resetSessionState();
  const els = new Map([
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

  const baseOv = {
    isolation: { proxy_reachable: true, bridge_reachable: true },
    oauth: { pending_count: 0 },
    default_server: "alpha",
    servers: [
      { id: "alpha", enabled: true, is_default: true },
      { id: "beta", enabled: true },
    ],
    bundles: [],
  };

  withFakeDom(els, () => {
    // 1. Standalone fallback: aggregate_mode === "default" with 2 enabled servers -> no __aggregate__
    renderTopBar({ ...baseOv, aggregate_mode: "default" });
    let vals = els.get("mcp-switcher").options.map((o) => o.value);
    assert.ok(!vals.includes("__aggregate__"));

    // 2. PR 17A field: aggregate_active === false -> no __aggregate__
    renderTopBar({ ...baseOv, aggregate_mode: "auto", aggregate_active: false });
    vals = els.get("mcp-switcher").options.map((o) => o.value);
    assert.ok(!vals.includes("__aggregate__"));

    // 3. PR 17A field: aggregate_active === true -> includes __aggregate__
    renderTopBar({ ...baseOv, aggregate_mode: "auto", aggregate_active: true });
    vals = els.get("mcp-switcher").options.map((o) => o.value);
    assert.ok(vals.includes("__aggregate__"));
  });
});
