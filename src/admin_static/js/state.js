export const SVG_NS = "http://www.w3.org/2000/svg";
export const MASKED_PLACEHOLDER = "••••••••";
export const POLL_INTERVAL_MS = 3000;

export const state = {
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
};

export const $ = (id) => document.getElementById(id);

export function getState(key) {
  return state[key];
}

export function setState(key, value) {
  state[key] = value;
  return value;
}
