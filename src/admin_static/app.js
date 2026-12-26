import { state, $, setState, toggleStateFlag, clearLogEntries } from "./js/state.js";
import { initToastControls, updateTabBarOverflow } from "./js/api.js";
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

function activateTab(target, { focusTab = false } = {}) {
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

function initEventListeners() {
  initToastControls();
  setTabActivator((tab) => activateTab(tab, { focusTab: false }));
  setLogsTabActivator((tab) => activateTab(tab, { focusTab: false }));
  initDiagnosticsListeners();
  initTesterListeners();
  initLogsListeners();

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

  // Mobile status drawer toggle
  const statusToggle = $("status-drawer-toggle");
  const statusDrawer = $("topbar-status-drawer");
  if (statusToggle && statusDrawer) {
    statusToggle.addEventListener("click", () => {
      const isOpen = statusDrawer.classList.toggle("is-open");
      statusToggle.setAttribute("aria-expanded", isOpen ? "true" : "false");
    });
  }

  // Widget View toggle (updates both #app-shell and #workspace + aria-pressed)
  $("widget-view-btn").addEventListener("click", () => {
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
  });

  // Right pane tabs: click + roving tabindex keyboard navigation (ArrowLeft/ArrowRight/Home/End)
  const tabBtns = Array.from(document.querySelectorAll(".tab-btn"));
  tabBtns.forEach((btn, idx) => {
    btn.addEventListener("click", () => {
      activateTab(btn.dataset.tab, { focusTab: false });
    });
    btn.addEventListener("keydown", (evt) => {
      let nextIdx = null;
      if (evt.key === "ArrowRight") {
        nextIdx = (idx + 1) % tabBtns.length;
      } else if (evt.key === "ArrowLeft") {
        nextIdx = (idx - 1 + tabBtns.length) % tabBtns.length;
      } else if (evt.key === "Home") {
        nextIdx = 0;
      } else if (evt.key === "End") {
        nextIdx = tabBtns.length - 1;
      }
      if (nextIdx !== null) {
        evt.preventDefault();
        activateTab(tabBtns[nextIdx].dataset.tab, { focusTab: true });
      }
    });
  });

  // Tab bar overflow cues
  const tabBar = $("admin-tab-bar");
  if (tabBar) {
    tabBar.addEventListener("scroll", updateTabBarOverflow, { passive: true });
    window.addEventListener("resize", updateTabBarOverflow);
    if (typeof ResizeObserver !== "undefined") {
      const ro = new ResizeObserver(() => updateTabBarOverflow());
      ro.observe(tabBar);
    }
    window.requestAnimationFrame(updateTabBarOverflow);
  }

  // Log filters & polling controls
  document.querySelectorAll("[data-log-service]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setState("logService", btn.dataset.logService);
      document.querySelectorAll("[data-log-service]").forEach((b) => {
        const isAct = b.dataset.logService === state.logService;
        b.classList.toggle("active", isAct);
        b.setAttribute("aria-pressed", isAct ? "true" : "false");
      });
      renderLogs();
    });
  });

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

  // Servers & Connect tab controls
  initServersListeners();
  initConnectListeners();
  $("btn-new-server").addEventListener("click", resetServerForm);
  $("btn-reset-server-form").addEventListener("click", resetServerForm);
  $("btn-add-env").addEventListener("click", () => addEnvRow("", "", false));
  $("server-form").addEventListener("submit", saveServerForm);
  $("btn-reload-bridge").addEventListener("click", reloadBridgeManual);

  $("btn-toggle-import").addEventListener("click", () => {
    $("import-panel").classList.toggle("hidden");
  });
  $("btn-close-import").addEventListener("click", () => {
    $("import-panel").classList.add("hidden");
  });
  $("btn-import-preview").addEventListener("click", () => runImport(true));
  $("btn-import-apply").addEventListener("click", () => runImport(false));

  // OAuth tab controls
  $("btn-refresh-oauth").addEventListener("click", loadOAuthState);
  $("btn-revoke-all-tokens").addEventListener("click", (evt) => revokeAllTokens(evt.currentTarget));

  // Endpoint Tester controls
  document.querySelectorAll("[data-test-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setState("testTarget", btn.dataset.testTarget);
      document.querySelectorAll("[data-test-target]").forEach((b) => {
        const isAct = b.dataset.testTarget === state.testTarget;
        b.classList.toggle("active", isAct);
        b.setAttribute("aria-pressed", isAct ? "true" : "false");
      });
      updateTesterEndpointPreview();
    });
  });

  $("btn-run-smoke").addEventListener("click", () => runEndpointTest(false));
  $("btn-run-tool-call").addEventListener("click", () => runEndpointTest(true));

  document.querySelectorAll("[data-inspector-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      setState("inspectorTab", btn.dataset.inspectorTab);
      document.querySelectorAll("[data-inspector-tab]").forEach((b) => {
        const isAct = b.dataset.inspectorTab === state.inspectorTab;
        b.classList.toggle("active", isAct);
        b.setAttribute("aria-pressed", isAct ? "true" : "false");
      });
      renderInspector();
    });
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initEventListeners();
  checkSession();
});
