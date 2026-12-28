import { state, $, setState } from "./state.js";
import { apiFetch, formatApiError } from "./api.js";
import { copyTextWithToast, prefersReducedMotion } from "./dom_utils.js";
import { showToast, updateTabBarOverflow } from "./ui_helpers.js";
import { renderSimpleHome, renderSimpleHomeOffline } from "./simple_home.js";
import {
  renderSimpleTools,
  toggleSimpleTool,
  saveSimpleToolKeys,
  focusSimpleToolKey,
} from "./simple_tools.js";
import {
  fetchSimpleHealth,
  requestSimpleRepair,
  setSimpleHealthLoading,
  renderSimpleHealth,
  renderSimpleHealthError,
} from "./simple_health.js";
import { initUnifiedSettingsListeners, loadUnifiedSettings } from "./simple_settings.js";

let simpleInitialized = false;
let tabActivator = null;

function applySimpleMode({ activateDefaultTab = true, syncInitialTab = false } = {}) {
  const advancedEl = $("advanced-console");
  const isSimple = state.simpleMode !== false;
  if (advancedEl) advancedEl.classList.toggle("hidden", isSimple);
  document.querySelectorAll(".tab-btn-advanced").forEach((btn) => {
    btn.classList.toggle("hidden", isSimple);
  });
  const toggleBtn = $("mode-toggle-btn");
  if (toggleBtn) {
    toggleBtn.textContent = isSimple ? "Advanced settings" : "Back to Simple mode";
    toggleBtn.setAttribute("aria-pressed", isSimple ? "false" : "true");
  }
  if (activateDefaultTab && typeof tabActivator === "function") {
    if (isSimple) {
      tabActivator("home");
    } else if (syncInitialTab || state.activeTab === "home") {
      const targetTab = state.activeTab && state.activeTab !== "home" ? state.activeTab : "workers";
      tabActivator(targetTab);
    }
  }
  if (typeof updateTabBarOverflow === "function") {
    window.requestAnimationFrame(updateTabBarOverflow);
  }
}

export function setSimpleMode(isSimple, { activateDefaultTab = true } = {}) {
  setState("simpleMode", Boolean(isSimple));
  try {
    window.localStorage.setItem("astrolabe_mode", isSimple ? "simple" : "advanced");
  } catch (_) {
    // localStorage may be unavailable in hardened contexts; mode still applies in memory.
  }
  applySimpleMode({ activateDefaultTab });
  if (isSimple) {
    refreshSimpleHome();
  } else if (state.authenticated) {
    loadUnifiedSettings();
  }
}

export function initSimpleMode({ activateTab = null } = {}) {
  if (typeof activateTab === "function") {
    tabActivator = activateTab;
  }
  if (simpleInitialized) return;
  simpleInitialized = true;
  let stored = "simple";
  try {
    stored = window.localStorage.getItem("astrolabe_mode") || "simple";
  } catch (_) {
    stored = "simple";
  }
  setState("simpleMode", stored !== "advanced");
  initUnifiedSettingsListeners();
  applySimpleMode({ activateDefaultTab: true, syncInitialTab: true });
  window.addEventListener("astrolabe:settings-updated", () => refreshSimpleHome());

  const modeToggle = $("mode-toggle-btn");
  if (modeToggle) modeToggle.addEventListener("click", () => setSimpleMode(!state.simpleMode));
  const openAdv = $("simple-open-advanced-btn");
  if (openAdv) openAdv.addEventListener("click", () => setSimpleMode(false));
  const backSimple = $("advanced-simple-toggle-btn");
  if (backSimple) backSimple.addEventListener("click", () => setSimpleMode(true));

  const copyBtn = $("simple-copy-url-btn");
  if (copyBtn) {
    copyBtn.addEventListener("click", () => {
      const home = state.simpleHome;
      const url = (home && home.gemini_url) || (($("simple-gemini-url") || {}).textContent || "");
      if (!url || url.indexOf("…") >= 0) {
        showToast("Connect URL is not ready yet. Please retry shortly.", true);
        return;
      }
      copyTextWithToast(url, "Gemini connect URL");
    });
  }

  const fixBtn = $("simple-host-fix-btn");
  if (fixBtn) fixBtn.addEventListener("click", () => runSimpleRepairFlow("detect_public_host"));
  const testBtn = $("simple-test-btn");
  if (testBtn) testBtn.addEventListener("click", runSimpleHealthFlow);
  const addBtn = $("simple-add-btn");
  if (addBtn) addBtn.addEventListener("click", runSimpleQuickAdd);
  const addInput = $("simple-add-input");
  if (addInput) {
    addInput.addEventListener("keydown", (evt) => {
      if ((evt.ctrlKey || evt.metaKey) && evt.key === "Enter") {
        evt.preventDefault();
        runSimpleQuickAdd();
      }
    });
  }

  const pendingList = $("simple-pending-list");
  if (pendingList) {
    pendingList.addEventListener("click", (evt) => {
      const target = evt.target && evt.target.closest ? evt.target.closest("[data-simple-pending-action]") : null;
      if (target) runPendingAction(target);
    });
  }
  const toolsList = $("simple-tools-list");
  if (toolsList) {
    toolsList.addEventListener("click", (evt) => {
      const target = evt.target && evt.target.closest ? evt.target.closest("[data-simple-tool-action]") : null;
      if (target) runToolAction(target);
    });
  }
  const healthResults = $("simple-health-results");
  if (healthResults) {
    healthResults.addEventListener("click", (evt) => {
      const target = evt.target && evt.target.closest ? evt.target.closest("[data-simple-repair]") : null;
      if (target) runHealthRepair(target);
    });
  }
}

export function startSimplePolling() {
  // Polling is consolidated in auth.js pollTelemetryAndLogs; perform one-shot settings sync only.
  stopSimplePolling();
  if (!state.authenticated) return;
  if (state.simpleMode === false) loadUnifiedSettings();
}

export function stopSimplePolling() {
  if (state.simplePollTimer) {
    clearTimeout(state.simplePollTimer);
  }
  setState("simplePollTimer", null);
}

export async function refreshSimpleHome() {
  if (state.simpleHomeInFlight) return null;
  setState("simpleHomeInFlight", true);
  try {
    const res = await apiFetch("/api/home");
    if (res.ok && res.data) {
      renderSimpleHome(res.data);
      renderSimpleTools(res.data.servers || []);
      return res.data;
    }
    if (res.networkError) renderSimpleHomeOffline();
    return null;
  } finally {
    setState("simpleHomeInFlight", false);
  }
}

async function runPendingAction(btn) {
  if (state.simplePendingBusy) return;
  const requestId = btn.dataset.requestId || "";
  const action = btn.dataset.simplePendingAction || "";
  if (!requestId || (action !== "approve" && action !== "deny")) return;
  setState("simplePendingBusy", true);
  if (state.simpleHome) renderSimpleHome(state.simpleHome);
  try {
    const res = await apiFetch(
      `/api/oauth/pending/${encodeURIComponent(requestId)}/${action}`,
      { method: "POST", body: {} }
    );
    if (res.ok) {
      showToast(action === "approve" ? "Connection approved. Gemini will continue automatically." : "Connection request denied.");
    } else {
      showToast(`Authorization action failed: ${formatApiError(res, "Request failed")}`, true);
    }
  } finally {
    setState("simplePendingBusy", false);
    await refreshSimpleHome();
    const pendingList = $("simple-pending-list");
    const nextAction = pendingList ? pendingList.querySelector("[data-simple-pending-action]") : null;
    if (nextAction && typeof nextAction.focus === "function") {
      nextAction.focus();
    } else {
      const fallback = $("simple-copy-url-btn") || $("mode-toggle-btn");
      if (fallback && typeof fallback.focus === "function") fallback.focus();
    }
    if (state.simpleHealthData) runSimpleHealthFlow();
  }
}

function findSimpleTool(serverId) {
  const home = state.simpleHome;
  const list = home && Array.isArray(home.servers) ? home.servers : [];
  return list.find((s) => String(s.id) === String(serverId)) || null;
}

async function runToolAction(btn) {
  const action = btn.dataset.simpleToolAction || "";
  const serverId = btn.dataset.serverId || "";
  if (!serverId) return;
  if (action === "toggle-detail") {
    const card = btn.closest ? btn.closest(".simple-tool-card") : null;
    const detail = card ? card.querySelector("[data-role='detail']") : null;
    if (detail) detail.classList.toggle("hidden");
    return;
  }
  if (action === "toggle") {
    const nextEnabled = btn.dataset.enabled !== "1";
    btn.disabled = true;
    const res = await toggleSimpleTool(serverId, nextEnabled);
    if (res.ok) {
      showToast(nextEnabled ? `Enabled ${serverId}` : `Disabled ${serverId}`);
    } else {
      showToast(`Toggle failed: ${formatApiError(res, "Request failed")}`, true);
    }
    await refreshSimpleHome();
    return;
  }
  if (action === "save-key") {
    const tool = findSimpleTool(serverId);
    if (!tool) return;
    const card = btn.closest ? btn.closest(".simple-tool-card") : null;
    const inputs = card ? Array.from(card.querySelectorAll(".simple-key-input")) : [];
    const values = {};
    inputs.forEach((input) => {
      const val = String(input.value || "").trim();
      if (val) values[input.dataset.envKey || ""] = val;
    });
    if (Object.keys(values).length === 0) {
      showToast("Enter an API key first.", true);
      return;
    }
    btn.disabled = true;
    const res = await saveSimpleToolKeys(tool, values);
    if (res.ok) {
      showToast(`Saved keys for ${serverId}`);
      await refreshSimpleHome();
    } else {
      showToast(`Save failed: ${formatApiError(res, "Request failed")}`, true);
      btn.disabled = false;
    }
  }
}

async function runSimpleQuickAdd() {
  const input = $("simple-add-input");
  const errorEl = $("simple-add-error");
  const btn = $("simple-add-btn");
  if (!input || !btn) return;
  const text = String(input.value || "").trim();
  if (errorEl) {
    errorEl.classList.add("hidden");
    errorEl.textContent = "";
  }
  if (!text) {
    if (errorEl) {
      errorEl.textContent = "Paste an npx / uvx command or MCP JSON.";
      errorEl.classList.remove("hidden");
    }
    return;
  }
  btn.disabled = true;
  const prevLabel = btn.textContent;
  btn.textContent = "Adding…";
  try {
    const res = await apiFetch("/api/servers/quick-add", { method: "POST", body: { input: text } });
    if (res.ok && res.data) {
      input.value = "";
      const ids = Array.isArray(res.data.created_ids) ? res.data.created_ids : [];
      const label = ids.length > 0 ? ids.join(", ") : "new tool";
      showToast(`Added ${label} and hot-reloaded`);
      await refreshSimpleHome();
    } else {
      const msg = formatApiError(res, "Add failed");
      if (errorEl) {
        errorEl.textContent = msg;
        errorEl.classList.remove("hidden");
      }
      showToast(msg, true);
    }
  } finally {
    btn.disabled = false;
    btn.textContent = prevLabel || "Add tool";
  }
}

export async function runSimpleHealthFlow() {
  if (state.simpleHealthLoading) return;
  setSimpleHealthLoading(true);
  try {
    const res = await fetchSimpleHealth();
    if (res.ok && res.data) {
      renderSimpleHealth(res.data);
      await refreshSimpleHome();
    } else {
      renderSimpleHealthError(formatApiError(res, "Test connection failed"));
    }
  } finally {
    setSimpleHealthLoading(false);
  }
}

async function runSimpleRepairFlow(action) {
  showToast("Running one-click repair…");
  const res = await requestSimpleRepair(action);
  if (res.ok && res.data) {
    const ok = res.data.ok !== false;
    showToast(ok ? (res.data.detail || "Repair complete") : (res.data.detail || "Some steps did not finish"), !ok);
  } else {
    showToast(`Repair failed: ${formatApiError(res, "Request failed")}`, true);
  }
  await refreshSimpleHome();
  await runSimpleHealthFlow();
}

async function runHealthRepair(btn) {
  const action = btn.dataset.simpleRepair || "";
  const serverId = btn.dataset.serverId || "";
  if (action === "approve_pending") {
    const pendingCard = $("simple-pending-card");
    if (pendingCard) {
      pendingCard.scrollIntoView({ block: "start", behavior: prefersReducedMotion() ? "auto" : "smooth" });
    }
    return;
  }
  if (action === "focus_key") {
    const tool = findSimpleTool(serverId);
    const envKey = tool && Array.isArray(tool.missing_env) && tool.missing_env.length > 0 ? tool.missing_env[0] : "";
    if (!focusSimpleToolKey(serverId, envKey)) {
      showToast("Could not find the API key input. Refresh the page and retry.", true);
    }
    return;
  }
  if (action === "detect_public_host" || action === "reload_stack") {
    btn.disabled = true;
    await runSimpleRepairFlow(action);
    return;
  }
}
