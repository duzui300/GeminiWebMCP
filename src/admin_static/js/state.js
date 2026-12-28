export const SVG_NS = "http://www.w3.org/2000/svg";
export const MASKED_PLACEHOLDER = "••••••••";
export const POLL_INTERVAL_MS = 3000;
export const MAX_LOG_ENTRIES = 500;

function createInitialState() {
  return {
    authenticated: false,
    csrfToken: "",
    activeTab: "workers",
    selectedServerId: "default",
    widgetMode: false,
    pollingPaused: false,
    pollTimer: null,
    pollInFlight: false,
    sessionGen: 0,
    adminOffline: false,
    overview: null,
    serversData: null,
    editingServerId: null,
    oauthState: null,
    logEntries: [],
    bridgeAfter: 0,
    proxyAfter: 0,
    bridgeEpoch: "",
    proxyEpoch: "",
    logService: "all",
    logLevel: "",
    logQuery: "",
    testTarget: "bridge",
    testResult: null,
    selectedStepIdx: 0,
    inspectorTab: "response",
    selectedWorkerSlot: null,
    dialTimer: null,
    oauthCountdownTimer: null,
    pendingActionsInFlight: new Map(),
    connectMode: "aggregated",
    proxySnippetTab: "cloudflare",
    customBaseDomain: "",
    editingBundleId: null,
    importLastPreview: null,
    connectDrawerServerId: null,
    connectDrawerData: null,
    connectDrawerClient: "gemini_web",
    connectDrawerTriggerEl: null,
    diagnosticsData: null,
    diagnosticsExportLocalData: null,
    diagnosticsRendered: false,
    diagnosticsLocalOnly: false,
    diagnosticsLoading: false,
    discoveredTools: [],
    testerArgsDirty: false,
    simpleMode: true,
    simpleHome: null,
    simplePollTimer: null,
    simpleHomeInFlight: false,
    simplePendingBusy: false,
    simpleHealthData: null,
    simpleHealthLoading: false,
  };
}

const _store = createInitialState();

// Read-focused state reference exported for compatibility; feature modules
// must mutate via setState / patchState / domain helpers below.
export const state = _store;

export const $ = (id) => document.getElementById(id);

function assertKnownKey(key) {
  if (!Object.prototype.hasOwnProperty.call(_store, key)) {
    throw new Error(`Unknown admin UI state key: ${String(key)}`);
  }
}

export function getState(key) {
  assertKnownKey(key);
  return _store[key];
}

export function setState(key, value) {
  assertKnownKey(key);
  _store[key] = value;
  return value;
}

export function patchState(updates) {
  if (!updates || typeof updates !== "object") {
    return _store;
  }
  for (const [key, value] of Object.entries(updates)) {
    setState(key, value);
  }
  return _store;
}

export function toggleStateFlag(key) {
  assertKnownKey(key);
  const next = !_store[key];
  _store[key] = next;
  return next;
}

export function incrementSessionGen() {
  _store.sessionGen += 1;
  return _store.sessionGen;
}

export function appendLogEntries(entries, maxEntries = MAX_LOG_ENTRIES) {
  if (!Array.isArray(entries) || entries.length === 0) {
    return _store.logEntries;
  }
  const merged = _store.logEntries.concat(entries);
  const cap = Math.max(1, Number(maxEntries) || MAX_LOG_ENTRIES);
  _store.logEntries = merged.length > cap ? merged.slice(-cap) : merged;
  return _store.logEntries;
}

export function clearLogEntries() {
  _store.logEntries = [];
  return _store.logEntries;
}

export function setPendingActionInFlight(key, value = true) {
  _store.pendingActionsInFlight.set(key, value);
}

export function deletePendingActionInFlight(key) {
  return _store.pendingActionsInFlight.delete(key);
}

export function clearPendingActionsInFlight() {
  _store.pendingActionsInFlight.clear();
}

export function resetSessionState() {
  const nextGen = _store.sessionGen + 1;
  Object.assign(_store, createInitialState(), { sessionGen: nextGen });
  return _store;
}
