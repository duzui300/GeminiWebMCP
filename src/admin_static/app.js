import { state, $, setState, toggleStateFlag, clearLogEntries } from "./js/state.js";
import { initToastControls, updateTabBarOverflow, initRovingTablist } from "./js/ui_helpers.js";
import { checkSession, submitLogin, logout } from "./js/auth.js";
import { renderAstrolabe, renderWorkersAndSessions, setTabActivator } from "./js/overview.js";
import { renderLogs, initLogsListeners, setLogsTabActivator } from "./js/logs.js";
import { loadDiagnostics, renderDiagnostics, initDiagnosticsListeners } from "./js/diagnostics.js";
import {
  loadServers,
  addEnvRow,
  resetServerForm,
  saveServerForm,
  runImport,
  reloadBridgeManual,
  initServersListeners,
} from "./js/servers.js";
import { initConnectListeners } from "./js/connect.js";
import { loadOAuthState, revokeAllTokens } from "./js/oauth.js";
import {
  updateTesterEndpointPreview,
  resetTesterServerState,
  runEndpointTest,
  renderInspector,
  initTesterListeners,
} from "./js/tester.js";
import { initSimpleMode, setSimpleMode } from "./js/simple.js";

export function activateTab(target, { focusTab = false } = {}) {
  if (target !== "home" && state.simpleMode !== false) {
    setSimpleMode(false, { activateDefaultTab: false });
  }
  setState("activeTab", target);
  const tabs = Array.from(document.querySelectorAll(".tab-btn"));
  tabs.forEach((b) => {
    const isAct = b.dataset.tab === target;
    b.classList.toggle("active", isAct);
    b.setAttribute("aria-selected", isAct ? "true" : "false");
    b.setAttribute("tabindex", isAct ? "0" : "-1");
    if (isAct && focusTab) {
      b.focus();
    }
  });
  document.querySelectorAll(".tab-panel").forEach((p) => {
    p.classList.toggle("hidden", p.id !== `panel-${target}`);
  });
  if (target === "servers") loadServers();
  if (target === "oauth") loadOAuthState();
  if (target === "diagnostics") {
    if (!state.diagnosticsData) {
      loadDiagnostics({ refresh: false });
    } else if (!state.diagnosticsRendered) {
      renderDiagnostics(state.diagnosticsData);
    }
  }
}

function initTopbarControls() {
  $("login-form").addEventListener("submit", submitLogin);
  $("logout-btn").addEventListener("click", logout);

  $("mcp-switcher").addEventListener("change", (evt) => {
    setState("selectedServerId", evt.target.value);
    setState("selectedWorkerSlot", null);
    if (state.overview) {
      renderAstrolabe(state.overview);
      renderWorkersAndSessions(state.overview);
    }
    resetTesterServerState();
    updateTesterEndpointPreview();
  });

  const statusToggle = $("status-drawer-toggle");
  const statusDrawer = $("topbar-status-drawer");
  if (statusToggle && statusDrawer) {
    statusToggle.addEventListener("click", () => {
      const isOpen = statusDrawer.classList.toggle("is-open");
      statusToggle.setAttribute("aria-expanded", isOpen ? "true" : "false");
    });
  }

  $("widget-view-btn").addEventListener("click", () => toggleWidgetMode(statusToggle, statusDrawer));
}

function toggleWidgetMode(statusToggle, statusDrawer) {
  toggleStateFlag("widgetMode");
  $("app-shell").classList.toggle("widget-mode", state.widgetMode);
  $("workspace").classList.toggle("widget-mode", state.widgetMode);
  const btn = $("widget-view-btn");
  btn.textContent = state.widgetMode ? "FULL VIEW" : "WIDGET VIEW";
  btn.setAttribute("aria-pressed", state.widgetMode ? "true" : "false");
  if (statusDrawer && statusToggle && state.widgetMode) {
    statusDrawer.classList.remove("is-open");
    statusToggle.setAttribute("aria-expanded", "false");
  }
  if (statusToggle) {
    if (state.widgetMode) {
      statusToggle.setAttribute("inert", "");
      statusToggle.setAttribute("tabindex", "-1");
      statusToggle.setAttribute("aria-hidden", "true");
    } else {
      statusToggle.removeAttribute("inert");
      statusToggle.removeAttribute("tabindex");
      statusToggle.removeAttribute("aria-hidden");
    }
  }
  window.requestAnimationFrame(updateTabBarOverflow);
}

function initTabBarControls() {
  Array.from(document.querySelectorAll(".tab-btn")).forEach((btn) => {
    btn.addEventListener("click", () => activateTab(btn.dataset.tab, { focusTab: false }));
  });
  const tabBar = $("admin-tab-bar");
  if (!tabBar) return;
  initRovingTablist(tabBar, {
    tabSelector: ".tab-btn:not(.hidden)",
    onActivate: (tabBtn) => activateTab(tabBtn.dataset.tab, { focusTab: true }),
  });
  tabBar.addEventListener("scroll", updateTabBarOverflow, { passive: true });
  window.addEventListener("resize", updateTabBarOverflow);
  if (typeof ResizeObserver !== "undefined") {
    const ro = new ResizeObserver(() => updateTabBarOverflow());
    ro.observe(tabBar);
  }
  window.requestAnimationFrame(updateTabBarOverflow);
}

function bindToggleGroup(selector, dataKey, stateKey, onChange) {
  document.querySelectorAll(selector).forEach((btn) => {
    btn.addEventListener("click", () => {
      setState(stateKey, btn.dataset[dataKey]);
      document.querySelectorAll(selector).forEach((b) => {
        const isAct = b.dataset[dataKey] === state[stateKey];
        b.classList.toggle("active", isAct);
        b.setAttribute("aria-pressed", isAct ? "true" : "false");
      });
      onChange();
    });
  });
}

function initLogAndRegistryControls() {
  bindToggleGroup("[data-log-service]", "logService", "logService", renderLogs);
  $("log-level-filter").addEventListener("change", (evt) => {
    setState("logLevel", evt.target.value);
    renderLogs();
  });
  $("log-search-input").addEventListener("input", (evt) => {
    setState("logQuery", evt.target.value);
    renderLogs();
  });
  $("pause-polling-btn").addEventListener("click", () => {
    toggleStateFlag("pollingPaused");
    const pauseBtn = $("pause-polling-btn");
    pauseBtn.textContent = state.pollingPaused ? "Resume Polling" : "Pause Polling";
    pauseBtn.setAttribute("aria-pressed", state.pollingPaused ? "true" : "false");
    if (state.overview) renderAstrolabe(state.overview);
  });
  $("clear-logs-btn").addEventListener("click", () => {
    clearLogEntries();
    renderLogs();
  });

  initServersListeners();
  initConnectListeners();
  $("btn-new-server").addEventListener("click", resetServerForm);
  $("btn-reset-server-form").addEventListener("click", resetServerForm);
  $("btn-add-env").addEventListener("click", () => addEnvRow("", "", false));
  $("server-form").addEventListener("submit", saveServerForm);
  $("btn-reload-bridge").addEventListener("click", reloadBridgeManual);
  $("btn-toggle-import").addEventListener("click", () => $("import-panel").classList.toggle("hidden"));
  $("btn-close-import").addEventListener("click", () => $("import-panel").classList.add("hidden"));
  $("btn-import-preview").addEventListener("click", () => runImport(true));
  $("btn-import-apply").addEventListener("click", () => runImport(false));
  $("btn-refresh-oauth").addEventListener("click", loadOAuthState);
  $("btn-revoke-all-tokens").addEventListener("click", (evt) => revokeAllTokens(evt.currentTarget));
}

export function initEventListeners() {
  initToastControls();
  setTabActivator((tab) => activateTab(tab, { focusTab: false }));
  setLogsTabActivator((tab) => activateTab(tab, { focusTab: false }));
  initDiagnosticsListeners();
  initTesterListeners();
  initLogsListeners();
  initSimpleMode({ activateTab });
  initTopbarControls();
  initTabBarControls();
  initLogAndRegistryControls();
  bindToggleGroup("[data-test-target]", "testTarget", "testTarget", updateTesterEndpointPreview);
  $("btn-run-smoke").addEventListener("click", () => runEndpointTest(false));
  $("btn-run-tool-call").addEventListener("click", () => runEndpointTest(true));
  bindToggleGroup("[data-inspector-tab]", "inspectorTab", "inspectorTab", renderInspector);
}

if (typeof document !== "undefined" && !globalThis.__ASTROLABE_TEST_MODE__) {
  document.addEventListener("DOMContentLoaded", () => {
    initEventListeners();
    checkSession();
  });
}
