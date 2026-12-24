import { state, $, POLL_INTERVAL_MS } from "./state.js";
import { apiFetch, setUnauthorizedHandler } from "./api.js";
import { loadOverview, startDialTimer, stopDialTimer } from "./overview.js";
import { loadLogs } from "./logs.js";
import { loadServers } from "./servers.js";
import { loadOAuthState, stopPendingCountdownTimer } from "./oauth.js";

export function handleSessionExpired() {
  state.authenticated = false;
  state.csrfToken = "";
  stopPolling();
  stopDialTimer();
  stopPendingCountdownTimer();
  $("app-shell").classList.add("hidden");
  $("login-gate").classList.remove("hidden");
  $("owner-code-input").focus();
}

setUnauthorizedHandler(handleSessionExpired);

export async function checkSession() {
  const res = await apiFetch("/api/auth/session");
  if (res.ok && res.data && res.data.authenticated) {
    state.authenticated = true;
    state.csrfToken = res.data.csrf_token || "";
    enterApp();
  } else {
    handleSessionExpired();
  }
}

export async function submitLogin(evt) {
  evt.preventDefault();
  const errEl = $("login-error");
  errEl.classList.add("hidden");
  const code = $("owner-code-input").value.trim();
  if (!code) return;
  const res = await apiFetch("/api/auth/login", {
    method: "POST",
    body: { owner_code: code },
  });
  if (res.ok && res.data && res.data.ok) {
    $("owner-code-input").value = "";
    state.authenticated = true;
    state.csrfToken = res.data.csrf_token || "";
    enterApp();
  } else {
    errEl.textContent = (res.data && res.data.error) ? `Authentication failed: ${res.data.error}` : "Invalid owner_code";
    errEl.classList.remove("hidden");
  }
}

export async function logout() {
  await apiFetch("/api/auth/logout", { method: "POST", body: {} });
  handleSessionExpired();
}

export function enterApp() {
  $("login-gate").classList.add("hidden");
  $("app-shell").classList.remove("hidden");
  refreshAll();
  startPolling();
  startDialTimer();
}

export function startPolling() {
  stopPolling();
  state.pollTimer = setInterval(() => {
    if (!state.pollingPaused && state.authenticated) {
      pollTelemetryAndLogs();
    }
  }, POLL_INTERVAL_MS);
}

export function stopPolling() {
  if (state.pollTimer) {
    clearInterval(state.pollTimer);
    state.pollTimer = null;
  }
}

export async function refreshAll() {
  await Promise.all([
    pollTelemetryAndLogs(),
    loadServers(),
    loadOAuthState(),
  ]);
}

export async function pollTelemetryAndLogs() {
  await Promise.all([loadOverview(), loadLogs()]);
  if (state.activeTab === "oauth") {
    await loadOAuthState();
  }
}
