import test from "node:test";
import assert from "node:assert/strict";

import { state, resetSessionState } from "../../src/admin_static/js/state.js";
import { dismissToast } from "../../src/admin_static/js/ui_helpers.js";
import {
  loadDiagnostics,
  renderDiagnostics,
  initDiagnosticsListeners,
} from "../../src/admin_static/js/diagnostics.js";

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
  const listeners = new Map();
  const el = {
    tagName: tag.toUpperCase(),
    textContent: "",
    className: "",
    checked: false,
    disabled: false,
    dataset: {},
    children: [],
    classList: makeClassList(),
    appendChild(child) { el.children.push(child); return child; },
    setAttribute() {},
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    trigger(type) {
      (listeners.get(type) || []).forEach((fn) => fn());
    },
  };
  return el;
}

function withFakeDom(elementsMap, fn) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevFetch = globalThis.fetch;
  globalThis.window = {
    requestAnimationFrame(cb) { cb(); },
    matchMedia() { return { matches: true }; },
  };
  globalThis.document = {
    addEventListener() {},
    getElementById(id) { return elementsMap.get(id) || null; },
    createElement(tag) { return makeFakeEl(tag); },
    createTextNode(t) { return { textContent: String(t) }; },
  };
  const restore = () => {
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

test("diagnostics: renderDiagnostics renders summary, context warnings, category cards, and remediation", () => {
  resetSessionState();
  const ids = [
    "diag-status-dot", "diag-overall-label", "diag-count-pass", "diag-count-warn",
    "diag-count-fail", "diag-count-skip", "tab-diagnostics-badge",
    "diag-context-warnings", "diag-groups-container",
  ];
  const elements = new Map(ids.map((id) => [id, makeFakeEl()]));

  withFakeDom(elements, () => {
    renderDiagnostics({
      overall_status: "ECLIPSE",
      summary: { pass: 2, warn: 1, fail: 1, skip: 0 },
      context: {
        registry_error: "bad json",
        registry_synthetic: true,
        public_host_configured: false,
      },
      checks: [
        { id: "c1", category: "security_secrets", status: "pass", label: "Owner code", message: "0600 ok" },
        { id: "c2", category: "services_ports", status: "fail", label: "Bridge port", message: "offline", remediation: "python3 src/bridge.py" },
        { id: "c3", category: "custom_cat", status: "warn", label: "Custom warn", message: "check host", remediation: "Run `python3 src/doctor.py` to inspect." },
      ],
    });
  });

  assert.equal(state.diagnosticsRendered, true);
  assert.equal(elements.get("diag-overall-label").textContent, "ECLIPSE");
  assert.equal(elements.get("diag-count-fail").textContent, "1 FAIL");
  assert.equal(elements.get("tab-diagnostics-badge").textContent, "2");
  assert.equal(elements.get("tab-diagnostics-badge").classList.contains("is-eclipse"), true);
  assert.equal(elements.get("diag-context-warnings").children.length, 3);
  assert.equal(elements.get("diag-context-warnings").classList.contains("hidden"), false);
  // 3 non-empty categories rendered
  assert.equal(elements.get("diag-groups-container").children.length, 3);
});

test("diagnostics: loadDiagnostics and initDiagnosticsListeners handle API success and errors", async () => {
  resetSessionState();
  const ids = [
    "btn-run-diagnostics", "diag-local-only", "global-toast", "global-toast-msg",
    "diag-status-dot", "diag-overall-label", "diag-count-pass", "diag-count-warn",
    "diag-count-fail", "diag-count-skip", "tab-diagnostics-badge",
    "diag-context-warnings", "diag-groups-container",
  ];
  const elements = new Map(ids.map((id) => [id, makeFakeEl()]));
  const fetchedUrls = [];

  await withFakeDom(elements, async () => {
    globalThis.fetch = async (url) => {
      fetchedUrls.push(url);
      if (url.includes("refresh=1")) {
        return { ok: false, status: 500, json: async () => ({ error: "doctor_failed" }) };
      }
      return {
        ok: true,
        status: 200,
        json: async () => ({
          summary: { pass: 1, warn: 0, fail: 0, skip: 0 },
          context: { public_host_configured: true },
          checks: [{ id: "ok1", category: "security_secrets", status: "pass", label: "Secrets", message: "ok" }],
        }),
      };
    };

    initDiagnosticsListeners();
    await loadDiagnostics({ refresh: false });
    assert.equal(state.diagnosticsData.summary.pass, 1);
    assert.equal(elements.get("diag-overall-label").textContent, "SEALED");

    elements.get("diag-local-only").checked = true;
    elements.get("diag-local-only").trigger("change");
    await new Promise((r) => setTimeout(r, 5));
    assert.equal(state.diagnosticsLocalOnly, true);
    assert.ok(fetchedUrls.some((u) => u.includes("local_only=1")));

    await loadDiagnostics({ refresh: true });
    assert.ok(elements.get("global-toast-msg").textContent.includes("doctor_failed"));
    dismissToast();
  });
});
