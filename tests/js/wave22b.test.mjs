import test from "node:test";
import assert from "node:assert/strict";

import { state, setState, resetSessionState } from "../../src/admin_static/js/state.js";
import { loadUnifiedSettings, saveUnifiedSettings } from "../../src/admin_static/js/simple_settings.js";
import { initServersListeners } from "../../src/admin_static/js/servers.js";
import { renderSimpleTools } from "../../src/admin_static/js/simple_tools.js";
import { renderSimplePending } from "../../src/admin_static/js/simple_home.js";
import { dismissToast } from "../../src/admin_static/js/ui_helpers.js";

function makeClassList(initial = []) {
  const set = new Set(initial);
  return {
    add: (...cls) => cls.forEach((c) => set.add(c)),
    remove: (...cls) => cls.forEach((c) => set.delete(c)),
    contains: (c) => set.has(c),
    toggle: (c, force) => {
      if (force === undefined) {
        if (set.has(c)) {
          set.delete(c);
          return false;
        }
        set.add(c);
        return true;
      }
      if (force) {
        set.add(c);
        return true;
      }
      set.delete(c);
      return false;
    },
  };
}

function makeFakeEl(tag = "div", id = "") {
  const children = [];
  const listeners = new Map();
  const attrMap = new Map();
  let _className = "";
  const el = {
    tagName: tag.toUpperCase(),
    id,
    textContent: "",
    value: "",
    type: "",
    disabled: false,
    dataset: {},
    classList: makeClassList(),
    children,
    parentNode: null,
    get className() {
      return _className;
    },
    set className(val) {
      _className = String(val || "");
      el.classList = makeClassList(_className.split(/\s+/).filter(Boolean));
    },
    appendChild(child) {
      if (child.parentNode && Array.isArray(child.parentNode.children)) {
        const oldIdx = child.parentNode.children.indexOf(child);
        if (oldIdx >= 0) child.parentNode.children.splice(oldIdx, 1);
      }
      child.parentNode = el;
      children.push(child);
      return child;
    },
    insertBefore(child, refNode) {
      if (child.parentNode && Array.isArray(child.parentNode.children)) {
        const oldIdx = child.parentNode.children.indexOf(child);
        if (oldIdx >= 0) child.parentNode.children.splice(oldIdx, 1);
      }
      child.parentNode = el;
      if (!refNode) {
        children.push(child);
        return child;
      }
      const refIdx = children.indexOf(refNode);
      if (refIdx >= 0) {
        children.splice(refIdx, 0, child);
      } else {
        children.push(child);
      }
      return child;
    },
    remove() {
      if (el.parentNode && Array.isArray(el.parentNode.children)) {
        const idx = el.parentNode.children.indexOf(el);
        if (idx >= 0) el.parentNode.children.splice(idx, 1);
      }
      el.parentNode = null;
    },
    setAttribute(k, v) {
      attrMap.set(k, String(v));
      if (k === "class") el.className = String(v);
    },
    getAttribute(k) {
      return attrMap.has(k) ? attrMap.get(k) : null;
    },
    removeAttribute(k) {
      attrMap.delete(k);
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent(evt) {
      for (const fn of listeners.get(evt.type) || []) fn(evt);
    },
    querySelectorAll(sel) {
      const out = [];
      const matches = (node) => {
        if (sel.startsWith(".")) {
          return node.classList && node.classList.contains(sel.slice(1));
        }
        const m = sel.match(/^\[data-([a-z-]+)=["']([^"']+)["']\]$/);
        if (m) {
          const key = m[1].replace(/-([a-z])/g, (_, ch) => ch.toUpperCase());
          return node.dataset && node.dataset[key] === m[2];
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
  const prevFetch = globalThis.fetch;
  const prevCustomEvent = globalThis.CustomEvent;
  const winListeners = new Map();
  const doc = {
    getElementById: (id) => elementsById[id] || null,
    createElement: (tag) => makeFakeEl(tag),
    querySelectorAll: () => [],
    querySelector: () => null,
    addEventListener: () => {},
    removeEventListener: () => {},
  };
  globalThis.CustomEvent = class FakeCustomEvent {
    constructor(type, init = {}) {
      this.type = type;
      this.detail = init.detail;
    }
  };
  globalThis.document = doc;
  globalThis.window = {
    location: { origin: "http://127.0.0.1:8030" },
    matchMedia: () => ({ matches: true }),
    setTimeout,
    clearTimeout,
    requestAnimationFrame: () => {},
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, new Set());
      winListeners.get(type).add(fn);
    },
    dispatchEvent(evt) {
      const list = winListeners.get(evt.type);
      if (list) {
        for (const fn of list) fn(evt);
      }
      return true;
    },
  };
  return {
    doc,
    restore() {
      globalThis.document = prevDoc;
      globalThis.window = prevWin;
      globalThis.fetch = prevFetch;
      globalThis.CustomEvent = prevCustomEvent;
    },
  };
}

test("wave22b: saveUnifiedSettings omits unchanged aggregate_mode and includes it when modified", async () => {
  resetSessionState();
  const els = {
    "settings-public-host": makeFakeEl("input", "settings-public-host"),
    "settings-base-domain": makeFakeEl("input", "settings-base-domain"),
    "settings-aggregate-mode": makeFakeEl("select", "settings-aggregate-mode"),
    "settings-source-badge": makeFakeEl("span", "settings-source-badge"),
    "settings-status": makeFakeEl("div", "settings-status"),
    "btn-settings-save": makeFakeEl("button", "btn-settings-save"),
    "global-toast": makeFakeEl("div", "global-toast"),
    "global-toast-msg": makeFakeEl("span", "global-toast-msg"),
  };
  const postedBodies = [];
  const env = installFakeDom(els);
  try {
    globalThis.fetch = async (url, opts = {}) => {
      if (url === "/api/settings" && (!opts.method || opts.method === "GET")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            public_host: "",
            public_base_domain: "",
            aggregate_mode: "auto",
            aggregate_mode_source: "default",
            public_host_source: "unset",
          }),
        };
      }
      if (url === "/api/settings" && opts.method === "POST") {
        const body = JSON.parse(opts.body);
        postedBodies.push(body);
        return {
          ok: true,
          status: 200,
          json: async () => ({
            public_host: body.public_host,
            public_base_domain: body.public_base_domain,
            aggregate_mode: body.aggregate_mode || "auto",
            aggregate_mode_source: body.aggregate_mode ? "env" : "default",
            public_host_source: "env",
            reload: { bridge: { reloaded: true }, proxy: { reloaded: true } },
          }),
        };
      }
      throw new Error(`Unexpected fetch ${url}`);
    };

    await loadUnifiedSettings();
    els["settings-public-host"].value = "box.tail.ts.net";
    await saveUnifiedSettings();
    assert.equal(postedBodies.length, 1);
    assert.equal(postedBodies[0].public_host, "box.tail.ts.net");
    assert.equal("aggregate_mode" in postedBodies[0], false, "Unchanged aggregate_mode must be omitted");

    // Changing aggregate_mode includes it in the POST payload and updates baseline snapshot.
    els["settings-aggregate-mode"].value = "aggregated";
    await saveUnifiedSettings();
    assert.equal(postedBodies.length, 2);
    assert.equal(postedBodies[1].aggregate_mode, "aggregated");

    // Subsequent save without changing aggregate_mode again omits it.
    els["settings-public-host"].value = "next.tail.ts.net";
    await saveUnifiedSettings();
    assert.equal(postedBodies.length, 3);
    assert.equal("aggregate_mode" in postedBodies[2], false, "aggregate_mode should be omitted after baseline updates");
  } finally {
    dismissToast();
    env.restore();
  }
});

test("wave22b: astrolabe:settings-updated triggers loadServers and loadOverview in Advanced Mode", async () => {
  resetSessionState();
  const els = {
    "settings-public-host": makeFakeEl("input", "settings-public-host"),
    "settings-base-domain": makeFakeEl("input", "settings-base-domain"),
    "settings-aggregate-mode": makeFakeEl("select", "settings-aggregate-mode"),
    "settings-source-badge": makeFakeEl("span", "settings-source-badge"),
    "settings-status": makeFakeEl("div", "settings-status"),
    "btn-settings-save": makeFakeEl("button", "btn-settings-save"),
    "servers-list": makeFakeEl("div", "servers-list"),
    "bundles-list": makeFakeEl("div", "bundles-list"),
    "global-toast": makeFakeEl("div", "global-toast"),
    "global-toast-msg": makeFakeEl("span", "global-toast-msg"),
  };
  const fetchedUrls = [];
  const env = installFakeDom(els);
  try {
    globalThis.fetch = async (url, opts = {}) => {
      fetchedUrls.push(`${opts.method || "GET"} ${url}`);
      if (url === "/api/settings" && opts.method === "POST") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            public_host: "updated.tail.ts.net",
            public_base_domain: "",
            aggregate_mode: "auto",
            reload: { bridge: { reloaded: true }, proxy: { reloaded: true } },
          }),
        };
      }
      if (url === "/api/servers") {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            servers: [],
            bundles: [],
            public_host: "updated.tail.ts.net",
          }),
        };
      }
      if (url === "/api/overview") {
        return {
          ok: false,
          status: 204,
          json: async () => null,
        };
      }
      return { ok: false, status: 404, json: async () => null };
    };

    initServersListeners();
    els["settings-public-host"].value = "updated.tail.ts.net";
    await saveUnifiedSettings();
    await new Promise((r) => setTimeout(r, 10));

    assert.ok(fetchedUrls.includes("GET /api/servers"), `Expected /api/servers refresh, got ${JSON.stringify(fetchedUrls)}`);
    assert.ok(fetchedUrls.includes("GET /api/overview"), `Expected /api/overview refresh, got ${JSON.stringify(fetchedUrls)}`);
    assert.equal(state.serversData && state.serversData.public_host, "updated.tail.ts.net");
  } finally {
    dismissToast();
    env.restore();
  }
});

test("wave22b: renderSimpleTools reconciles cards in place, preserving typed API keys and open error details", () => {
  const listEl = makeFakeEl("div", "simple-tools-list");
  const countEl = makeFakeEl("span", "simple-tools-count");
  const env = installFakeDom({
    "simple-tools-list": listEl,
    "simple-tools-count": countEl,
  });
  try {
    // 1. Empty -> non-empty transition
    renderSimpleTools([]);
    assert.equal(listEl.children.length, 1);
    assert.equal(listEl.children[0].dataset.role, "empty");

    const initialServers = [
      {
        id: "alpha",
        name: "Alpha Tool",
        status: "needs_key",
        status_label: "Needs API key",
        description: "Needs secret",
        command_name: "npx",
        missing_env: ["OPENAI_API_KEY"],
        enabled: true,
        is_default: true,
      },
      {
        id: "beta",
        name: "Beta Tool",
        status: "error",
        status_label: "Error",
        issue: "Initial crash",
        enabled: true,
        is_default: false,
      },
    ];
    renderSimpleTools(initialServers);
    assert.equal(listEl.children.length, 2);
    const alphaCard = listEl.children[0];
    const betaCard = listEl.children[1];
    const alphaInput = alphaCard.querySelector(".simple-key-input");
    assert.ok(alphaInput, "Expected API key input");
    alphaInput.value = "sk-live-typed-secret";

    const betaDetail = betaCard.querySelector('[data-role="detail"]');
    assert.ok(betaDetail, "Expected error detail panel");
    assert.equal(betaDetail.classList.contains("hidden"), true);
    // User clicks "View reason" to open detail panel
    betaDetail.classList.remove("hidden");

    // 2. Background poll updates status/meta/issue & adds a second missing key without destroying existing nodes
    renderSimpleTools([
      {
        id: "alpha",
        name: "Alpha Tool",
        status: "needs_key",
        status_label: "Still needs key",
        description: "Updated description",
        command_name: "npx",
        missing_env: ["OPENAI_API_KEY", "EXTRA_TOKEN"],
        enabled: true,
        is_default: true,
      },
      {
        id: "beta",
        name: "Beta Tool",
        status: "error",
        status_label: "Error",
        issue: "Updated crash reason",
        enabled: false,
        is_default: false,
      },
    ]);
    assert.equal(listEl.children[0], alphaCard, "Alpha card DOM node must be preserved");
    assert.equal(listEl.children[1], betaCard, "Beta card DOM node must be preserved");
    const alphaInputs = alphaCard.querySelectorAll(".simple-key-input");
    assert.equal(alphaInputs.length, 2);
    assert.equal(alphaInputs[0], alphaInput, "Existing API key input node must be preserved");
    assert.equal(alphaInputs[0].value, "sk-live-typed-secret", "Typed API key value must survive poll");
    assert.equal(alphaInputs[1].dataset.envKey, "EXTRA_TOKEN");

    const betaDetailAfter = betaCard.querySelector('[data-role="detail"]');
    assert.equal(betaDetailAfter, betaDetail, "Error detail DOM node must be preserved");
    assert.equal(betaDetailAfter.classList.contains("hidden"), false, "Open error detail must stay open across polls");
    assert.equal(betaDetailAfter.textContent, "Updated crash reason");

    // 3. Reorder, clear error, and save keys -> removes detail & key form, preserves card identity
    renderSimpleTools([
      {
        id: "beta",
        name: "Beta Tool",
        status: "connected",
        status_label: "Connected · 2 tools",
        enabled: true,
      },
      {
        id: "alpha",
        name: "Alpha Tool",
        status: "connected",
        status_label: "Connected · 1 tool",
        enabled: true,
      },
    ]);
    assert.equal(listEl.children[0], betaCard, "Reordered beta card must keep node identity");
    assert.equal(listEl.children[1], alphaCard, "Reordered alpha card must keep node identity");
    assert.equal(betaCard.querySelector('[data-role="detail"]'), null, "Detail panel must be removed when error clears");
    assert.equal(alphaCard.querySelector(".simple-key-input"), null, "Key inputs must be removed when leaving needs_key");

    // 4. Remove all -> returns to empty placeholder cleanly
    renderSimpleTools([]);
    assert.equal(listEl.children.length, 1);
    assert.equal(listEl.children[0].dataset.role, "empty");
  } finally {
    env.restore();
  }
});

test("wave22b: renderSimplePending reconciles items in place, preserving buttons and updating countdown/disabled", () => {
  resetSessionState();
  const card = makeFakeEl("section", "simple-pending-card");
  card.classList.add("hidden");
  const listEl = makeFakeEl("div", "simple-pending-list");
  const countEl = makeFakeEl("span", "simple-pending-count");
  const env = installFakeDom({
    "simple-pending-card": card,
    "simple-pending-list": listEl,
    "simple-pending-count": countEl,
  });
  try {
    const nowSec = Math.floor(Date.now() / 1000);
    const req1 = {
      request_id: "req-1",
      client_name: "Gemini Web",
      redirect_uri: "https://gemini.google.com/cb",
      redirect_host_trusted: true,
      resource: "https://box.tail.ts.net/mcp",
      scope: "mcp:read",
      expires_at: nowSec + 180,
    };
    const req2 = {
      request_id: "req-2",
      client_name: "Claude Desktop",
      redirect_uri: "https://claude.ai/cb",
      redirect_host_trusted: true,
      resource: "https://box.tail.ts.net/mcp",
      scope: "mcp:write",
      expires_at: nowSec + 240,
    };

    renderSimplePending([req1, req2]);
    assert.equal(card.classList.contains("hidden"), false);
    assert.equal(countEl.textContent, "2");
    assert.equal(listEl.children.length, 2);

    const item1 = listEl.children[0];
    const item2 = listEl.children[1];
    const approve1 = item1.querySelector('[data-simple-pending-action="approve"]');
    const deny1 = item1.querySelector('[data-simple-pending-action="deny"]');
    const meta1 = item1.querySelector('[data-role="meta"]');
    const initialMeta = meta1.textContent;
    assert.equal(approve1.disabled, false);

    // Poll updates expiry countdown and busy disabled flag without recreating item or buttons
    setState("simplePendingBusy", true);
    renderSimplePending([
      { ...req2, expires_at: nowSec + 120 },
      { ...req1, expires_at: nowSec + 60 },
    ]);
    assert.equal(listEl.children[0], item2, "Reordered item2 must keep DOM identity");
    assert.equal(listEl.children[1], item1, "Reordered item1 must keep DOM identity");
    assert.equal(item1.querySelector('[data-simple-pending-action="approve"]'), approve1, "Approve button must not be recreated");
    assert.equal(item1.querySelector('[data-simple-pending-action="deny"]'), deny1, "Deny button must not be recreated");
    assert.equal(approve1.disabled, true);
    assert.equal(deny1.disabled, true);
    assert.notEqual(meta1.textContent, initialMeta, "Expiry countdown text must update in place");

    // Removing all pending requests hides card and clears list
    setState("simplePendingBusy", false);
    renderSimplePending([]);
    assert.equal(listEl.children.length, 0);
    assert.equal(card.classList.contains("hidden"), true);
    assert.equal(countEl.textContent, "0");
  } finally {
    env.restore();
  }
});
