import test from "node:test";
import assert from "node:assert/strict";

import { setState, resetSessionState } from "../../src/admin_static/js/state.js";
import {
  reconcileWorkerRunes,
  hideRunePopover,
  setRuneHandlers,
} from "../../src/admin_static/js/astrolabe_runes.js";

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

function makeFakeSvgEl(tag = "g") {
  const attrs = new Map();
  const listeners = new Map();
  const el = {
    tagName: tag.toUpperCase(),
    textContent: "",
    dataset: {},
    children: [],
    parentNode: null,
    classList: makeClassList(),
    setAttribute(k, v) {
      attrs.set(k, String(v));
      if (k === "class") {
        el.classList = makeClassList(String(v).split(/\s+/).filter(Boolean));
      }
    },
    getAttribute(k) { return attrs.has(k) ? attrs.get(k) : null; },
    removeAttribute(k) { attrs.delete(k); },
    appendChild(child) {
      child.parentNode = el;
      el.children.push(child);
      return child;
    },
    remove() {
      if (el.parentNode) {
        const idx = el.parentNode.children.indexOf(el);
        if (idx >= 0) el.parentNode.children.splice(idx, 1);
      }
    },
    querySelector(sel) {
      const cls = sel.startsWith(".") ? sel.slice(1) : null;
      const walk = (node) => {
        for (const c of node.children || []) {
          if (cls && c.classList && c.classList.contains(cls)) return c;
          const nested = walk(c);
          if (nested) return nested;
        }
        return null;
      };
      return walk(el);
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    trigger(type, evt = {}) {
      (listeners.get(type) || []).forEach((fn) => fn(evt));
    },
    contains(other) { return other === el || el.children.includes(other); },
  };
  return el;
}

function withFakeSvgDom(elementsMap, fn) {
  const prevDoc = globalThis.document;
  const prevWin = globalThis.window;
  globalThis.window = { matchMedia() { return { matches: true }; } };
  globalThis.document = {
    addEventListener() {},
    getElementById(id) { return elementsMap.get(id) || null; },
    createElementNS(_ns, tag) { return makeFakeSvgEl(tag); },
    createElement(tag) { return makeFakeSvgEl(tag); },
  };
  try {
    return fn();
  } finally {
    globalThis.document = prevDoc;
    globalThis.window = prevWin;
  }
}

test("astrolabe_runes: renders standard, compact, and dual-orbit density tiers and removes stale runes", () => {
  resetSessionState();
  setState("selectedServerId", "alpha");
  const elements = new Map([
    ["astrolabe-rune-popover", makeFakeSvgEl("div")],
    ["rune-popover-slot", makeFakeSvgEl("span")],
    ["rune-popover-status", makeFakeSvgEl("span")],
    ["rune-popover-pid", makeFakeSvgEl("span")],
    ["rune-popover-inflight", makeFakeSvgEl("span")],
    ["rune-popover-streams", makeFakeSvgEl("span")],
  ]);
  const workersGroup = makeFakeSvgEl("g");

  withFakeSvgDom(elements, () => {
    // 1. Standard tier (3 workers: busy, idle, fault)
    const standard = reconcileWorkerRunes(workersGroup, {
      iso: { bridge_reachable: true },
      srvHealth: {
        pool_size: 3,
        workers: [
          { slot: 0, pid: 101, alive: true, initialized: true, in_flight: 2, active_streams: 1 },
          { slot: 1, pid: 102, alive: true, initialized: true, in_flight: 0, active_streams: 0 },
          { slot: 2, pid: 103, alive: false, initialized: false, in_flight: 0, active_streams: 0 },
        ],
      },
      ov: { servers: [{ id: "alpha", pool_size: 3 }] },
    });
    assert.equal(standard.count, 3);
    assert.equal(standard.busyCount, 1);
    assert.equal(workersGroup.children.length, 3);
    assert.equal(workersGroup.children[0].classList.contains("is-busy"), true);
    assert.equal(workersGroup.children[0].getAttribute("filter"), "url(#brass-glow)");
    assert.equal(workersGroup.children[2].classList.contains("is-fault"), true);
    assert.equal(workersGroup.children[2].dataset.statusLabel, "FAULT");

    // Show popover for faulted rune via mouseenter and verify content
    workersGroup.children[2].trigger("mouseenter");
    assert.equal(elements.get("astrolabe-rune-popover").classList.contains("hidden"), false);
    assert.equal(elements.get("astrolabe-rune-popover").classList.contains("is-fault"), true);
    assert.equal(elements.get("rune-popover-status").textContent, "FAULT");
    assert.equal(elements.get("rune-popover-pid").textContent, "103");

    // 2. Compact tier (10 workers)
    const compactWorkers = Array.from({ length: 10 }, (_, i) => ({ slot: i, alive: true, initialized: true, in_flight: 0 }));
    const compact = reconcileWorkerRunes(workersGroup, {
      iso: { bridge_reachable: true },
      srvHealth: { pool_size: 10, workers: compactWorkers },
      ov: { servers: [{ id: "alpha", pool_size: 10 }] },
    });
    assert.equal(compact.count, 10);
    assert.equal(workersGroup.children[0].classList.contains("is-compact"), true);
    assert.equal(workersGroup.children[0].classList.contains("is-dense"), false);

    // 3. Dual-orbit dense tier (18 workers)
    const denseWorkers = Array.from({ length: 18 }, (_, i) => ({ slot: i, alive: false, initialized: false, in_flight: 0 }));
    reconcileWorkerRunes(workersGroup, {
      iso: { bridge_reachable: true },
      srvHealth: { pool_size: 18, workers: denseWorkers },
      ov: { servers: [{ id: "alpha", pool_size: 18 }] },
    });
    assert.equal(workersGroup.children.length, 18);
    assert.equal(workersGroup.children[0].classList.contains("is-dense"), true);

    // 4. Shrink back to 1 worker — stale runes removed and popover hidden
    reconcileWorkerRunes(workersGroup, {
      iso: { bridge_reachable: true },
      srvHealth: { pool_size: 1, workers: [{ slot: 0, pid: 101, alive: true, initialized: true, in_flight: 0 }] },
      ov: { servers: [{ id: "alpha", pool_size: 1 }] },
    });
    assert.equal(workersGroup.children.length, 1);
    assert.equal(elements.get("astrolabe-rune-popover").classList.contains("hidden"), true);
    hideRunePopover();
  });
});

test("astrolabe_runes: click handler routes faulted rune to jumpToFaultLogs and healthy rune to onSelectWorker", () => {
  resetSessionState();
  setState("selectedServerId", "alpha");
  const selected = [];
  const faulted = [];
  setRuneHandlers({
    jumpToFaultLogs: (slot, pid) => faulted.push({ slot, pid }),
    selectWorkerSlot: (key) => selected.push(key),
    setWorkerRowHover: () => {},
  });

  const workersGroup = makeFakeSvgEl("g");
  withFakeSvgDom(new Map(), () => {
    reconcileWorkerRunes(workersGroup, {
      iso: { bridge_reachable: true },
      srvHealth: {
        pool_size: 2,
        workers: [
          { slot: 0, pid: 200, alive: true, initialized: true, in_flight: 0 },
          { slot: 1, pid: 201, alive: false, initialized: false, in_flight: 0 },
        ],
      },
      ov: { servers: [{ id: "alpha", pool_size: 2 }] },
    });
    workersGroup.children[0].trigger("click", { stopPropagation() {} });
    workersGroup.children[1].trigger("click", { stopPropagation() {} });
  });

  assert.deepEqual(selected, ["alpha:0", "alpha:1"]);
  assert.deepEqual(faulted, [{ slot: 1, pid: 201 }]);
});
