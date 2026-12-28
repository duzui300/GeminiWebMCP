import test from "node:test";
import assert from "node:assert/strict";

import { state, setState, resetSessionState } from "../../src/admin_static/js/state.js";
import { dismissToast } from "../../src/admin_static/js/ui_helpers.js";
import { apiFetch } from "../../src/admin_static/js/api.js";
import {
  formatRemaining,
  stopPendingCountdownTimer,
  reconcilePendingCovenants,
  updateCovenantCard,
} from "../../src/admin_static/js/oauth_covenants.js";
import { handlePendingAction } from "../../src/admin_static/js/oauth.js";

function makeClassList(initial = []) {
  const set = new Set(initial);
  return {
    add(...cls) { cls.forEach((c) => set.add(c)); },
    remove(...cls) { cls.forEach((c) => set.delete(c)); },
    toggle(c, force) {
      if (force === undefined) {
        if (set.has(c)) set.delete(c);
        else set.add(c);
        return set.has(c);
      }
      if (force) set.add(c);
      else set.delete(c);
      return Boolean(force);
    },
    contains(c) { return set.has(c); },
  };
}

function makeFakeEl(tag = "div") {
  const attrs = new Map();
  const listeners = new Map();
  const el = {
    tagName: tag.toUpperCase(),
    textContent: "",
    title: "",
    disabled: false,
    isConnected: true,
    dataset: {},
    children: [],
    parentNode: null,
    classList: makeClassList(),
    get className() { return this._className || ""; },
    set className(val) {
      this._className = String(val);
      this.classList = makeClassList(String(val).split(/\s+/).filter(Boolean));
    },
    setAttribute(k, v) { attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
    hasAttribute(k) { return attrs.has(k); },
    appendChild(child) { child.parentNode = el; el.children.push(child); return child; },
    insertBefore(child, ref) {
      child.parentNode = el;
      const idx = ref ? el.children.indexOf(ref) : -1;
      if (idx >= 0) el.children.splice(idx, 0, child);
      else el.children.push(child);
      return child;
    },
    remove() {
      el.isConnected = false;
      if (el.parentNode) {
        const idx = el.parentNode.children.indexOf(el);
        if (idx >= 0) el.parentNode.children.splice(idx, 1);
      }
    },
    matches(sel) {
      if (sel.startsWith(".")) return el.classList.contains(sel.slice(1));
      const m = sel.match(/^\[([a-zA-Z0-9_-]+)=["']([^"']+)["']\]$/);
      if (m) {
        const attrKey = m[1];
        const attrVal = m[2];
        if (attrKey === "data-field") return el.dataset.field === attrVal;
        if (attrKey === "data-covenant-action") return el.dataset.covenantAction === attrVal;
        if (attrKey === "data-request-id") return el.dataset.requestId === attrVal;
        return attrs.get(attrKey) === attrVal;
      }
      const clsAttr = sel.match(/^\.([a-zA-Z0-9_-]+)\[([a-zA-Z0-9_-]+)=["']([^"']+)["']\]$/);
      if (clsAttr) {
        return el.classList.contains(clsAttr[1]) && (
          (clsAttr[2] === "data-request-id" && el.dataset.requestId === clsAttr[3]) ||
          attrs.get(clsAttr[2]) === clsAttr[3]
        );
      }
      return el.tagName.toLowerCase() === sel.toLowerCase();
    },
    querySelector(sel) {
      const all = el.querySelectorAll(sel);
      return all[0] || null;
    },
    querySelectorAll(sel) {
      const results = [];
      const parts = sel.split(",").map((s) => s.trim());
      const walk = (node) => {
        for (const c of node.children || []) {
          if (parts.some((p) => c.matches && c.matches(p))) results.push(c);
          walk(c);
        }
      };
      walk(el);
      return results;
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    removeEventListener() {},
    click() {
      (listeners.get("click") || []).forEach((fn) => fn());
    },
    focus() {},
    contains(other) { return other === el; },
  };
  Object.defineProperty(el, "firstElementChild", { get() { return el.children[0] || null; } });
  return el;
}

function withFakeDom(elementsMap, fn) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevFetch = globalThis.fetch;
  const prevCss = globalThis.CSS;
  globalThis.CSS = { escape: (s) => String(s) };
  globalThis.window = {
    matchMedia() { return { matches: true }; },
    requestAnimationFrame(cb) { cb(); },
  };
  globalThis.document = {
    activeElement: null,
    body: makeFakeEl("body"),
    getElementById(id) { return elementsMap.get(id) || null; },
    createElement(tag) { return makeFakeEl(tag); },
    createElementNS(_ns, tag) { return makeFakeEl(tag); },
    addEventListener() {},
    removeEventListener() {},
  };
  const restore = () => {
    stopPendingCountdownTimer();
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    globalThis.fetch = prevFetch;
    globalThis.CSS = prevCss;
  };
  try {
    const out = fn();
    if (out && typeof out.then === "function") return out.finally(restore);
    restore();
    return out;
  } catch (err) {
    restore();
    throw err;
  }
}

test("oauth_covenants: formatRemaining formats expired, seconds, minutes, hours, and days", () => {
  const now = Math.floor(Date.now() / 1000);
  assert.equal(formatRemaining(0), "—");
  assert.equal(formatRemaining(now - 5), "EXPIRED");
  assert.match(formatRemaining(now + 45), /^\d+s$/);
  assert.match(formatRemaining(now + 125), /^2m \d+s$/);
  assert.match(formatRemaining(now + 7300), /^2h \d+m$/);
  assert.match(formatRemaining(now + 3 * 86400 + 60), /^3d$/);
});

test("oauth_covenants: reconcilePendingCovenants handles untrusted two-step approval, updates, and empty cleanup", () => {
  resetSessionState();
  const grid = makeFakeEl("div");
  const elements = new Map([
    ["oauth-pending-grid", grid],
    ["oauth-pending-count", makeFakeEl("span")],
    ["sr-announcer", makeFakeEl("div")],
  ]);
  const invoked = [];

  withFakeDom(elements, () => {
    const now = Math.floor(Date.now() / 1000);
    reconcilePendingCovenants(
      grid,
      [{
        request_id: "req-1",
        client_name: "Untrusted App",
        client_id: "cli-1",
        resource: "/mcp/alpha",
        scope: "mcp:read",
        redirect_uri: "https://evil.example/cb",
        redirect_host_trusted: false,
        expires_at: now + 300,
      }],
      (id, action) => invoked.push({ id, action })
    );
    assert.ok(state.oauthCountdownTimer !== null);
    const card = grid.querySelector(".covenant-card");
    assert.ok(card);
    assert.equal(card.classList.contains("is-untrusted"), true);

    // First click on untrusted approve arms confirmation; second click invokes action
    const approveBtn = card.querySelector(".btn-seal-approve");
    approveBtn.click();
    assert.equal(invoked.length, 0);
    assert.equal(approveBtn.dataset.armed, "1");
    approveBtn.click();
    assert.deepEqual(invoked, [{ id: "req-1", action: "approve" }]);

    // Update card to trusted
    updateCovenantCard(card, {
      request_id: "req-1",
      client_name: "Trusted App",
      client_id: "cli-1",
      redirect_uri: "https://gemini.google.com/cb",
      redirect_host_trusted: true,
      expires_at: now + 300,
    });
    assert.equal(card.classList.contains("is-untrusted"), false);

    // Reconcile empty list removes card, restores placeholder, and stops countdown timer
    reconcilePendingCovenants(grid, [], () => {});
    assert.equal(state.oauthCountdownTimer, null);
    assert.equal(grid.querySelectorAll(".covenant-card").length, 0);
    assert.ok(grid.children[0].classList.contains("empty-cell"));
  });
});

test("api.js: apiFetch refreshes CSRF token once on 403 invalid_csrf_token and retries mutation", async () => {
  resetSessionState();
  setState("csrfToken", "stale-token");
  const calls = [];
  const prevFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const hdrs = init.headers || {};
    calls.push({ url, method: init.method, csrf: hdrs["X-CSRF-Token"] });
    if (url === "/api/auth/session") {
      return { ok: true, status: 200, json: async () => ({ authenticated: true, csrf_token: "fresh-token" }) };
    }
    if (hdrs["X-CSRF-Token"] === "stale-token") {
      const resp = {
        ok: false,
        status: 403,
        json: async () => ({ error: "invalid_csrf_token" }),
        clone() { return resp; },
      };
      return resp;
    }
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  };
  try {
    const res = await apiFetch("/api/servers/reload", { method: "POST", body: {} });
    assert.equal(res.ok, true);
    assert.equal(state.csrfToken, "fresh-token");
    assert.equal(calls.length, 3);
    assert.equal(calls[0].csrf, "stale-token");
    assert.equal(calls[1].url, "/api/auth/session");
    assert.equal(calls[2].csrf, "fresh-token");
  } finally {
    globalThis.fetch = prevFetch;
  }
});

test("oauth.js: handlePendingAction approves, deduplicates in-flight, and recovers on error", async () => {
  resetSessionState();
  const grid = makeFakeEl("div");
  const toast = makeFakeEl("div");
  const toastMsg = makeFakeEl("span");
  const banner = makeFakeEl("div");
  const elements = new Map([
    ["oauth-pending-grid", grid],
    ["oauth-redirect-banner", banner],
    ["oauth-source-badge", makeFakeEl("span")],
    ["oauth-pending-count", makeFakeEl("span")],
    ["oauth-clients-count", makeFakeEl("span")],
    ["oauth-tokens-count", makeFakeEl("span")],
    ["oauth-clients-tbody", makeFakeEl("tbody")],
    ["oauth-tokens-tbody", makeFakeEl("tbody")],
    ["oauth-error-banner", makeFakeEl("div")],
    ["global-toast", toast],
    ["global-toast-msg", toastMsg],
  ]);

  await withFakeDom(elements, async () => {
    let postCount = 0;
    globalThis.fetch = async (url, init) => {
      if (url.includes("/approve")) {
        postCount += 1;
        return { ok: true, status: 200, json: async () => ({ ok: true, redirect_url: "https://gemini.google.com/cb?code=123" }) };
      }
      if (url.includes("/deny")) {
        return { ok: false, status: 500, json: async () => ({ error: "proxy_down" }) };
      }
      if (url === "/api/oauth/state") {
        return { ok: true, status: 200, json: async () => ({ source: "proxy", pending: [], clients: [], tokens: [] }) };
      }
      return { ok: false, status: 500, json: async () => ({}) };
    };

    // Approve + concurrent duplicate call should only POST once
    await Promise.all([
      handlePendingAction("req-approve", "approve"),
      handlePendingAction("req-approve", "approve"),
    ]);
    assert.equal(postCount, 1);
    assert.equal(state.pendingActionsInFlight.has("req-approve"), false);
    assert.ok(banner.textContent.includes("Approved Redirect URL:"));

    // Deny failure clears in-flight lock and shows error toast
    await handlePendingAction("req-deny", "deny");
    assert.equal(state.pendingActionsInFlight.has("req-deny"), false);
    assert.ok(toastMsg.textContent.includes("proxy_down"));
    dismissToast();
  });
});
