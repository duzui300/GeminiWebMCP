import test from "node:test";
import assert from "node:assert/strict";

globalThis.__ASTROLABE_TEST_MODE__ = true;

import { state, setState, resetSessionState } from "../../src/admin_static/js/state.js";
import { activateTab, initEventListeners } from "../../src/admin_static/app.js";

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

function makeFakeEl(id = "", tag = "div", dataset = {}) {
  const attrs = new Map();
  const listeners = new Map();
  return {
    id,
    tagName: tag.toUpperCase(),
    textContent: "",
    value: "",
    checked: false,
    dataset: { ...dataset },
    children: [],
    classList: makeClassList(),
    setAttribute(k, v) { attrs.set(k, String(v)); },
    getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
    removeAttribute(k) { attrs.delete(k); },
    appendChild(c) { this.children.push(c); return c; },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    trigger(type, evt = {}) {
      (listeners.get(type) || []).forEach((fn) => fn(evt));
    },
    focus() { this.focused = true; },
    querySelectorAll() { return []; },
  };
}

test("app.js: activateTab toggles active tab classes, ARIA attributes, and panels", () => {
  resetSessionState();
  setState("simpleMode", false);

  const tabWorkers = makeFakeEl("tab-workers", "button", { tab: "workers" });
  const tabTester = makeFakeEl("tab-tester", "button", { tab: "tester" });
  const panelWorkers = makeFakeEl("panel-workers", "section");
  const panelTester = makeFakeEl("panel-tester", "section");

  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  globalThis.window = { requestAnimationFrame() {}, addEventListener() {}, matchMedia() { return { matches: true }; } };
  globalThis.document = {
    getElementById() { return null; },
    querySelectorAll(sel) {
      if (sel === ".tab-btn") return [tabWorkers, tabTester];
      if (sel === ".tab-panel") return [panelWorkers, panelTester];
      return [];
    },
  };
  try {
    activateTab("tester", { focusTab: true });
    assert.equal(state.activeTab, "tester");
    assert.equal(tabTester.classList.contains("active"), true);
    assert.equal(tabTester.getAttribute("aria-selected"), "true");
    assert.equal(tabTester.getAttribute("tabindex"), "0");
    assert.equal(tabTester.focused, true);
    assert.equal(tabWorkers.classList.contains("active"), false);
    assert.equal(panelTester.classList.contains("hidden"), false);
    assert.equal(panelWorkers.classList.contains("hidden"), true);
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
});

test("app.js: initEventListeners wires widget-view toggle and pause-polling controls cleanly", () => {
  resetSessionState();
  const elements = new Map();
  const getOrMake = (id) => {
    if (!elements.has(id)) elements.set(id, makeFakeEl(id));
    return elements.get(id);
  };

  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  const prevStorage = globalThis.localStorage;
  globalThis.localStorage = { getItem() { return null; }, setItem() {} };
  globalThis.window = {
    requestAnimationFrame() {},
    addEventListener() {},
    matchMedia() { return { matches: true }; },
  };
  globalThis.document = {
    getElementById(id) { return getOrMake(id); },
    querySelectorAll() { return []; },
    addEventListener() {},
  };
  try {
    initEventListeners();
    assert.equal(state.widgetMode, false);
    elements.get("widget-view-btn").trigger("click");
    assert.equal(state.widgetMode, true);
    assert.equal(elements.get("widget-view-btn").textContent, "FULL VIEW");
    assert.equal(elements.get("widget-view-btn").getAttribute("aria-pressed"), "true");

    assert.equal(state.pollingPaused, false);
    elements.get("pause-polling-btn").trigger("click");
    assert.equal(state.pollingPaused, true);
    assert.equal(elements.get("pause-polling-btn").textContent, "Resume Polling");
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
    globalThis.localStorage = prevStorage;
  }
});
