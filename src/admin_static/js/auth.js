import { state, $, POLL_INTERVAL_MS } from "./state.js";
import { apiFetch, setUnauthorizedHandler, showToast, updateTabBarOverflow } from "./api.js";
import { closeConnectDrawer } from "./connect.js";
import { loadOverview, startDialTimer, stopDialTimer } from "./overview.js";
import { loadLogs } from "./logs.js";
import { loadServers } from "./servers.js";
import { loadOAuthState, stopPendingCountdownTimer } from "./oauth.js";

export function handleSessionExpired() {
  state.authenticated = false;
  state.csrfToken = "";
  state.sessionGen = (state.sessionGen || 0) + 1;
  state.adminOffline = false;
  stopPolling();
  stopDialTimer();
  stopPendingCountdownTimer();

  closeConnectDrawer({ restoreFocus: false });
  const drawer = $("connect-drawer");
  const backdrop = $("connect-drawer-backdrop");
  if (drawer) drawer.classList.add("hidden");
  if (backdrop) backdrop.classList.add("hidden");
  state.connectDrawerServerId = null;
  state.connectDrawerData = null;
  state.connectDrawerTriggerEl = null;

  $("app-shell").classList.add("hidden");
  $("login-gate").classList.remove("hidden");
  const codeInput = $("owner-code-input");
  if (codeInput) codeInput.focus();
}

setUnauthorizedHandler(handleSessionExpired);

export async function checkSession() {
  const errEl = $("login-error");
  const res = await apiFetch("/api/auth/session");
  if (res.networkError) {
    handleSessionExpired();
    if (errEl) {
      errEl.textContent = "Local Admin server is unreachable. Verify `python3 src/admin.py` is running and retry.";
      errEl.classList.remove("hidden");
    }
    return;
  }
  if (res.ok && res.data && res.data.authenticated) {
    if (errEl) errEl.classList.add("hidden");
    state.authenticated = true;
    state.csrfToken = res.data.csrf_token || "";
    enterApp();
  } else {
    handleSessionExpired();
  }
}

function renderLoginGuidance(status, errorCode) {
  const box = $("login-guidance");
  if (!box) return;
  box.textContent = "";

  const isNotConfigured = status === 503 || errorCode === "owner_code_not_configured";
  const isInvalid = status === 401 || errorCode === "invalid_credentials";
  if (!isNotConfigured && !isInvalid) {
    box.classList.add("hidden");
    return;
  }

  const title = document.createElement("div");
  title.className = "login-guidance-title";
  title.textContent = isNotConfigured
    ? "SETUP REQUIRED: HOST OWNER CODE NOT CONFIGURED"
    : "TROUBLESHOOTING OWNER CODE";
  box.appendChild(title);

  const steps = isNotConfigured
    ? [
        {
          text: "1. Start the local OAuth proxy once or run the installer to generate ~/.config/mcp-auth-proxy/owner_code (0600):",
          cmd: "python3 src/server.py",
        },
        {
          text: "2. Or run Setup Readiness Doctor to inspect config directory permissions and secrets:",
          cmd: "python3 src/doctor.py",
        },
      ]
    : [
        {
          text: "Verify the owner_code matches ~/.config/mcp-auth-proxy/owner_code (whitespace is trimmed), or run Doctor to verify your config directory:",
          cmd: "python3 src/doctor.py",
        },
      ];

  steps.forEach((step) => {
    const p = document.createElement("p");
    p.className = "login-guidance-step";
    p.textContent = step.text;
    box.appendChild(p);

    const row = document.createElement("div");
    row.className = "login-guidance-cmd-row";
    const code = document.createElement("code");
    code.textContent = step.cmd;
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-outline-sm mono";
    btn.textContent = "Copy";
    btn.addEventListener("click", () => {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(step.cmd).then(() => {
          btn.textContent = "Copied";
          setTimeout(() => {
            if (btn.isConnected) btn.textContent = "Copy";
          }, 1400);
        });
      }
    });
    row.appendChild(code);
    row.appendChild(btn);
    box.appendChild(row);
  });

  box.classList.remove("hidden");
}

export async function submitLogin(evt) {
  evt.preventDefault();
  const errEl = $("login-error");
  const guideEl = $("login-guidance");
  errEl.classList.add("hidden");
  if (guideEl) guideEl.classList.add("hidden");
  const code = $("owner-code-input").value.trim();
  if (!code) return;
  const res = await apiFetch("/api/auth/login", {
    method: "POST",
    body: { owner_code: code },
  });
  if (res.networkError) {
    errEl.textContent = "Local Admin server is unreachable. Verify `python3 src/admin.py` is running and retry.";
    errEl.classList.remove("hidden");
    return;
  }
  if (res.ok && res.data && res.data.ok) {
    $("owner-code-input").value = "";
    state.authenticated = true;
    state.csrfToken = res.data.csrf_token || "";
    enterApp();
  } else {
    const errCode = (res.data && res.data.error) || "";
    if (res.status === 503 || errCode === "owner_code_not_configured") {
      errEl.textContent = "Host owner_code is not configured on this machine (HTTP 503).";
    } else if (res.status === 401 || errCode === "invalid_credentials") {
      errEl.textContent = "Invalid owner_code — credentials did not match the host secret.";
    } else {
      errEl.textContent = errCode ? `Authentication failed: ${errCode}` : "Authentication failed";
    }
    errEl.classList.remove("hidden");
    renderLoginGuidance(res.status, errCode);
  }
}

export async function logout() {
  try {
    const res = await apiFetch("/api/auth/logout", { method: "POST", body: {} });
    if (res.networkError) {
      showToast("Sign-out failed: Local Admin server is unreachable.", true);
      return;
    }
    if (res.ok || res.status === 401) {
      handleSessionExpired();
    } else {
      const detail = (res.data && (res.data.detail || res.data.error)) || `HTTP ${res.status}`;
      showToast(`Sign-out failed (${detail})`, true);
    }
  } catch (err) {
    showToast(`Sign-out failed: ${err && err.message ? err.message : "network error"}`, true);
  }
}

export function enterApp() {
  state.sessionGen = (state.sessionGen || 0) + 1;
  state.adminOffline = false;
  $("login-gate").classList.add("hidden");
  $("app-shell").classList.remove("hidden");
  window.requestAnimationFrame(updateTabBarOverflow);
  refreshAll();
  startPolling();
  startDialTimer();
}

function scheduleNextPoll(gen) {
  stopPolling();
  if (!state.authenticated || gen !== state.sessionGen) return;
  state.pollTimer = setTimeout(async () => {
    state.pollTimer = null;
    if (!state.authenticated || gen !== state.sessionGen) return;
    if (!state.pollingPaused) {
      await pollTelemetryAndLogs(gen);
    }
    if (state.authenticated && gen === state.sessionGen) {
      scheduleNextPoll(gen);
    }
  }, POLL_INTERVAL_MS);
}

export function startPolling() {
  scheduleNextPoll(state.sessionGen);
}

export function stopPolling() {
  if (state.pollTimer) {
    clearTimeout(state.pollTimer);
    state.pollTimer = null;
  }
}

export async function refreshAll() {
  const gen = state.sessionGen;
  await Promise.all([
    pollTelemetryAndLogs(gen),
    loadServers(),
    loadOAuthState(),
  ]);
}

export async function pollTelemetryAndLogs(expectedGen = state.sessionGen) {
  if (state.pollInFlight) return;
  if (!state.authenticated || expectedGen !== state.sessionGen) return;
  state.pollInFlight = true;
  try {
    const [ovRes, logRes] = await Promise.all([loadOverview(), loadLogs()]);
    if (!state.authenticated || expectedGen !== state.sessionGen) return;
    const isOffline = Boolean(
      (ovRes && ovRes.networkError) || (logRes && logRes.networkError)
    );
    if (isOffline) {
      if (!state.adminOffline) {
        state.adminOffline = true;
        showToast("Local Admin server unreachable — retrying automatically...", true);
      }
      return;
    }
    if (state.adminOffline) {
      state.adminOffline = false;
      showToast("Reconnected to Local Admin server");
    }
    if (state.activeTab === "oauth") {
      await loadOAuthState();
    }
  } catch (_) {
    if (!state.adminOffline && state.authenticated && expectedGen === state.sessionGen) {
      state.adminOffline = true;
      showToast("Local Admin server unreachable — retrying automatically...", true);
    }
  } finally {
    state.pollInFlight = false;
  }
}
