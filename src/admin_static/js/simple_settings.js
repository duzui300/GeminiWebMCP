import { $ } from "./state.js";
import { apiFetch, formatApiError } from "./api.js";
import { showToast } from "./ui_helpers.js";

let settingsInitialized = false;
let lastLoadedSettings = null;

function populateSettings(data) {
  const d = data && typeof data === "object" ? data : {};
  const publicHost = String(d.public_host || "").trim();
  const publicBaseDomain = String(d.public_base_domain || "").trim();
  const aggregateMode = String(d.aggregate_mode || "auto");
  lastLoadedSettings = {
    public_host: publicHost,
    public_base_domain: publicBaseDomain,
    aggregate_mode: aggregateMode,
  };
  const hostEl = $("settings-public-host");
  const baseEl = $("settings-base-domain");
  const modeEl = $("settings-aggregate-mode");
  if (hostEl) hostEl.value = String(d.public_host || "");
  if (baseEl) baseEl.value = String(d.public_base_domain || "");
  if (modeEl) modeEl.value = aggregateMode;
  const badge = $("settings-source-badge");
  if (badge) {
    const source = d.public_host_source || "unset";
    badge.textContent = `SOURCE: ${source.toUpperCase()}`;
  }
  const status = $("settings-status");
  if (status) {
    const hostText = d.public_host ? `Public ${d.public_host}` : "No public hostname configured";
    const modeText = `aggregate_mode=${aggregateMode} (${d.aggregate_mode_source || "default"})`;
    status.textContent = `${hostText} · ${modeText} · Ports ${d.ports ? `${d.ports.bridge}/${d.ports.proxy}/${d.ports.admin}` : "—"}`;
  }
}

export async function loadUnifiedSettings() {
  const res = await apiFetch("/api/settings");
  if (res.ok && res.data) {
    populateSettings(res.data);
    return res.data;
  }
  const status = $("settings-status");
  if (status) status.textContent = `Failed to load settings: ${formatApiError(res, "Request failed")}`;
  return null;
}

function notifyUpdated(data) {
  populateSettings(data);
  try {
    window.dispatchEvent(new CustomEvent("astrolabe:settings-updated"));
  } catch (_) {
    // CustomEvent may be unavailable in minimal test shims.
  }
}

function readUnifiedSettingsPayload() {
  const payload = {
    public_host: String(($("settings-public-host") || {}).value || "").trim(),
    public_base_domain: String(($("settings-base-domain") || {}).value || "").trim(),
  };
  const aggregateMode = String(($("settings-aggregate-mode") || {}).value || "auto");
  const baselineMode = lastLoadedSettings ? lastLoadedSettings.aggregate_mode : "auto";
  if (aggregateMode !== baselineMode) {
    payload.aggregate_mode = aggregateMode;
  }
  return payload;
}

function summarizeReloadOutcome(data) {
  const reload = data && data.reload ? data.reload : {};
  const bridgeOk = Boolean(reload.bridge && reload.bridge.reloaded);
  const proxyOk = Boolean(reload.proxy && reload.proxy.reloaded);
  const bothOk = bridgeOk && proxyOk;
  return {
    ok: bothOk,
    msg: bothOk
      ? "Settings saved. Bridge and Proxy hot-reloaded."
      : "Settings saved, but some services did not reload.",
  };
}

export async function saveUnifiedSettings() {
  const btn = $("btn-settings-save");
  const status = $("settings-status");
  const payload = readUnifiedSettingsPayload();
  if (btn) btn.disabled = true;
  if (status) status.textContent = "Saving and hot-reloading Bridge and Proxy…";
  try {
    const res = await apiFetch("/api/settings", { method: "POST", body: payload });
    if (res.ok && res.data) {
      notifyUpdated(res.data);
      const outcome = summarizeReloadOutcome(res.data);
      if (status) status.textContent = outcome.msg;
      showToast(outcome.msg, !outcome.ok);
    } else {
      const err = formatApiError(res, "Save failed");
      if (status) status.textContent = err;
      showToast(err, true);
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

export async function detectPublicHost() {
  const btn = $("btn-settings-detect");
  const status = $("settings-status");
  if (btn) btn.disabled = true;
  if (status) status.textContent = "Detecting Tailscale hostname…";
  try {
    const res = await apiFetch("/api/settings", { method: "POST", body: { auto_detect_host: true } });
    if (res.ok && res.data) {
      notifyUpdated(res.data);
      const msg = `Detected and saved public hostname: ${res.data.public_host}`;
      if (status) status.textContent = msg;
      showToast(msg);
    } else {
      const err = formatApiError(res, "Tailscale hostname not detected");
      if (status) status.textContent = err;
      showToast(err, true);
    }
  } finally {
    if (btn) btn.disabled = false;
  }
}

export function initUnifiedSettingsListeners() {
  if (settingsInitialized) return;
  settingsInitialized = true;
  const saveBtn = $("btn-settings-save");
  if (saveBtn) saveBtn.addEventListener("click", saveUnifiedSettings);
  const detectBtn = $("btn-settings-detect");
  if (detectBtn) detectBtn.addEventListener("click", detectPublicHost);
}
