import { state, $ } from "./js/state.js";
import { checkSession, submitLogin, logout } from "./js/auth.js";
import { renderAstrolabe, renderWorkersAndSessions } from "./js/overview.js";
import { renderLogs } from "./js/logs.js";
import {
  loadServers,
  addEnvRow,
  resetServerForm,
  saveServerForm,
  runImport,
  reloadBridgeManual,
} from "./js/servers.js";
import { loadOAuthState, revokeAllTokens } from "./js/oauth.js";
import {
  updateTesterEndpointPreview,
  runEndpointTest,
  renderInspector,
} from "./js/tester.js";

function initEventListeners() {
  $("login-form").addEventListener("submit", submitLogin);
  $("logout-btn").addEventListener("click", logout);

  $("mcp-switcher").addEventListener("change", (evt) => {
    state.selectedServerId = evt.target.value;
    if (state.overview) {
      renderAstrolabe(state.overview);
      renderWorkersAndSessions(state.overview);
    }
    updateTesterEndpointPreview();
  });

  $("widget-view-btn").addEventListener("click", () => {
    state.widgetMode = !state.widgetMode;
    $("workspace").classList.toggle("widget-mode", state.widgetMode);
    $("widget-view-btn").textContent = state.widgetMode ? "FULL VIEW" : "WIDGET VIEW";
  });

  // Right pane tabs
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      const target = btn.dataset.tab;
      state.activeTab = target;
      document.querySelectorAll(".tab-btn").forEach((b) => {
        const isAct = b.dataset.tab === target;
        b.classList.toggle("active", isAct);
        b.setAttribute("aria-selected", isAct ? "true" : "false");
      });
      document.querySelectorAll(".tab-panel").forEach((p) => {
        p.classList.toggle("hidden", p.id !== `panel-${target}`);
      });
      if (target === "servers") loadServers();
      if (target === "oauth") loadOAuthState();
    });
  });

  // Log filters & polling controls
  document.querySelectorAll("[data-log-service]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.logService = btn.dataset.logService;
      document.querySelectorAll("[data-log-service]").forEach((b) => {
        b.classList.toggle("active", b.dataset.logService === state.logService);
      });
      renderLogs();
    });
  });

  $("log-level-filter").addEventListener("change", (evt) => {
    state.logLevel = evt.target.value;
    renderLogs();
  });

  $("log-search-input").addEventListener("input", (evt) => {
    state.logQuery = evt.target.value;
    renderLogs();
  });

  $("pause-polling-btn").addEventListener("click", () => {
    state.pollingPaused = !state.pollingPaused;
    $("pause-polling-btn").textContent = state.pollingPaused ? "Resume Polling" : "Pause Polling";
    if (state.overview) renderAstrolabe(state.overview);
  });

  $("clear-logs-btn").addEventListener("click", () => {
    state.logEntries = [];
    renderLogs();
  });

  // Servers tab controls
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
  $("btn-revoke-all-tokens").addEventListener("click", revokeAllTokens);

  // Endpoint Tester controls
  document.querySelectorAll("[data-test-target]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.testTarget = btn.dataset.testTarget;
      document.querySelectorAll("[data-test-target]").forEach((b) => {
        b.classList.toggle("active", b.dataset.testTarget === state.testTarget);
      });
      updateTesterEndpointPreview();
    });
  });

  $("btn-run-smoke").addEventListener("click", () => runEndpointTest(false));
  $("btn-run-tool-call").addEventListener("click", () => runEndpointTest(true));

  document.querySelectorAll("[data-inspector-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.inspectorTab = btn.dataset.inspectorTab;
      document.querySelectorAll("[data-inspector-tab]").forEach((b) => {
        b.classList.toggle("active", b.dataset.inspectorTab === state.inspectorTab);
      });
      renderInspector();
    });
  });
}

document.addEventListener("DOMContentLoaded", () => {
  initEventListeners();
  checkSession();
});
