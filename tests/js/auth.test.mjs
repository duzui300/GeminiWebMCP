import test from "node:test";
import assert from "node:assert/strict";

import { state, setState, resetSessionState } from "../../src/admin_static/js/state.js";
import { dismissToast } from "../../src/admin_static/js/ui_helpers.js";
import {
  checkSession,
  submitLogin,
  logout,
  handleSessionExpired,
  pollTelemetryAndLogs,
  stopPolling,
} from "../../src/admin_static/js/auth.js";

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
  return {
    tagName: tag.toUpperCase(),
    textContent: "",
    value: "",
    className: "",
    isConnected: true,
    dataset: {},
    children: [],
    classList: makeClassList(),
    appendChild(c) { this.children.push(c); return c; },
    setAttribute() {},
    removeAttribute() {},
    addEventListener() {},
    focus() {},
    querySelector() { return null; },
    querySelectorAll() { return []; },
  };
}

function withFakeAuthDom(elementsMap, fn) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevFetch = globalThis.fetch;
  globalThis.window = {
    requestAnimationFrame() {},
    matchMedia() { return { matches: true }; },
  };
  globalThis.document = {
    getElementById(id) { return elementsMap.get(id) || null; },
    createElement(tag) { return makeFakeEl(tag); },
    querySelectorAll() { return []; },
    addEventListener() {},
  };
  const restore = () => {
    stopPolling();
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    globalThis.fetch = prevFetch;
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

function makeAuthElements() {
  const ids = [
    "login-error", "login-guidance", "owner-code-input", "login-gate", "app-shell",
    "connect-drawer", "connect-drawer-backdrop", "global-toast", "global-toast-msg",
  ];
  return new Map(ids.map((id) => [id, makeFakeEl()]));
}

test("auth: checkSession handles unauthenticated, networkError, and authenticated states", async () => {
  resetSessionState();
  const elements = makeAuthElements();

  await withFakeAuthDom(elements, async () => {
    globalThis.fetch = async () => { throw new Error("ECONNREFUSED"); };
    await checkSession();
    assert.equal(state.authenticated, false);
    assert.ok(elements.get("login-error").textContent.includes("unreachable"));

    globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({ authenticated: false }) });
    await checkSession();
    assert.equal(state.authenticated, false);
    assert.equal(elements.get("app-shell").classList.contains("hidden"), true);
    assert.equal(elements.get("login-gate").classList.contains("hidden"), false);
  });
});

test("auth: submitLogin renders 401 and 503 guidance and handles logout + handleSessionExpired", async () => {
  resetSessionState();
  const elements = makeAuthElements();

  await withFakeAuthDom(elements, async () => {
    elements.get("owner-code-input").value = "wrong-code";
    globalThis.fetch = async () => ({ ok: false, status: 401, json: async () => ({ error: "invalid_credentials" }) });
    await submitLogin({ preventDefault() {} });
    assert.ok(elements.get("login-error").textContent.includes("Invalid owner_code"));
    assert.equal(elements.get("login-guidance").classList.contains("hidden"), false);
    assert.ok(elements.get("login-guidance").children.length > 0);

    elements.get("owner-code-input").value = "any-code";
    globalThis.fetch = async () => ({ ok: false, status: 503, json: async () => ({ error: "owner_code_not_configured" }) });
    await submitLogin({ preventDefault() {} });
    assert.ok(elements.get("login-error").textContent.includes("HTTP 503"));
    assert.equal(elements.get("login-guidance").classList.contains("hidden"), false);

    // Logout clears session state
    setState("authenticated", true);
    setState("csrfToken", "tok-1");
    globalThis.fetch = async () => ({ ok: true, status: 200, json: async () => ({ ok: true }) });
    await logout();
    assert.equal(state.authenticated, false);
    assert.equal(state.csrfToken, "");

    // Direct handleSessionExpired resets drawer and auth flags
    setState("authenticated", true);
    setState("csrfToken", "tok-2");
    handleSessionExpired();
    assert.equal(state.authenticated, false);
    assert.equal(state.csrfToken, "");
  });
});

test("auth: pollTelemetryAndLogs marks adminOffline on network failure and recovers when online", async () => {
  resetSessionState();
  const elements = makeAuthElements();

  await withFakeAuthDom(elements, async () => {
    setState("authenticated", true);
    const gen = state.sessionGen;

    globalThis.fetch = async () => { throw new Error("network down"); };
    await pollTelemetryAndLogs(gen);
    assert.equal(state.adminOffline, true);
    assert.ok(elements.get("global-toast-msg").textContent.includes("unreachable"));

    globalThis.fetch = async () => ({ ok: false, status: 500, json: async () => ({ error: "err" }) });
    await pollTelemetryAndLogs(gen);
    assert.equal(state.adminOffline, false);
    assert.ok(elements.get("global-toast-msg").textContent.includes("Reconnected"));
    dismissToast();
    resetSessionState();
  });
});
