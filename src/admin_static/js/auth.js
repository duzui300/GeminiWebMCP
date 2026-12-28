import { state, $, POLL_INTERVAL_MS, setState, incrementSessionGen } from "./state.js";
import { copyTextWithToast } from "./dom_utils.js";
import { apiFetch, formatApiError, setUnauthorizedHandler } from "./api.js";
import { showToast, updateTabBarOverflow } from "./ui_helpers.js";
import { closeConnectDrawer } from "./connect.js";
import { loadOverview, startDialTimer, stopDialTimer } from "./overview.js";
import { loadLogs } from "./logs.js";
import { loadServers } from "./servers.js";
import { loadOAuthState, stopPendingCountdownTimer } from "./oauth.js";
import { startSimplePolling, stopSimplePolling, refreshSimpleHome } from "./simple.js";

export function handleSessionExpired() {
  setState("authenticated", false);
  setState("csrfToken", "");
  incrementSessionGen();
  setState("adminOffline", false);
  stopPolling();
  stopDialTimer();
  stopPendingCountdownTimer();
  stopSimplePolling();

  closeConnectDrawer({ restoreFocus: false });
  const drawer = $("connect-drawer");
  const backdrop = $("connect-drawer-backdrop");
  if (drawer) drawer.classList.add("hidden");
  if (backdrop) backdrop.classList.add("hidden");
  setState("connectDrawerServerId", null);
  setState("connectDrawerData", null);
  setState("connectDrawerTriggerEl", null);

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
    setState("authenticated", true);
    setState("csrfToken", res.data.csrf_token || "");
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
      copyTextWithToast(step.cmd, "", {
        onSuccess: () => {
          btn.textContent = "Copied";
          setTimeout(() => {
            if (btn.isConnected) btn.textContent = "Copy";
          }, 1400);
        },
        onFailure: () => {},
      });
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
    setState("authenticated", true);
    setState("csrfToken", res.data.csrf_token || "");
    enterApp();
  } else {
    const errCode = (res.data && res.data.error) || "";
    const hasStructuredDetail = Boolean(res.data && (res.data.detail || res.data.hint || res.data.retry_after));
    if (res.status === 429 || errCode === "rate_limited") {
      errEl.textContent = formatApiError(res, "Too many login attempts — please wait and retry");
    } else if (hasStructuredDetail) {
      errEl.textContent = formatApiError(res, "Authentication failed");
    } else if (res.status === 503 || errCode === "owner_code_not_configured") {
      errEl.textContent = "Host owner_code is not configured on this machine (HTTP 503).";
    } else if (res.status === 401 || errCode === "invalid_credentials") {
      errEl.textContent = "Invalid owner_code — credentials did not match the host secret.";
    } else {
      errEl.textContent = formatApiError(res, "Authentication failed");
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
      showToast(`Sign-out failed: ${formatApiError(res, "Request failed")}`, true);
    }
  } catch (err) {
    showToast(`Sign-out failed: ${err && err.message ? err.message : "network error"}`, true);
  }
}

export function enterApp() {
  incrementSessionGen();
  setState("adminOffline", false);
  $("login-gate").classList.add("hidden");
  $("app-shell").classList.remove("hidden");
  window.requestAnimationFrame(updateTabBarOverflow);
  refreshAll();
  startPolling();
  startDialTimer();
  startSimplePolling();
}

function scheduleNextPoll(gen) {
  stopPolling();
  if (!state.authenticated || gen !== state.sessionGen) return;
  setState("pollTimer", setTimeout(async () => {
    setState("pollTimer", null);
    if (!state.authenticated || gen !== state.sessionGen) return;
    if (!state.pollingPaused) {
      await pollTelemetryAndLogs(gen);
    }
    if (state.authenticated && gen === state.sessionGen) {
      scheduleNextPoll(gen);
    }
  }, POLL_INTERVAL_MS));
}

export function startPolling() {
  scheduleNextPoll(state.sessionGen);
}

export function stopPolling() {
  if (state.pollTimer) {
    clearTimeout(state.pollTimer);
    setState("pollTimer", null);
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
  setState("pollInFlight", true);
  try {
    const [ovRes, logRes] = await Promise.all([loadOverview(), loadLogs(), refreshSimpleHome()]);
    if (!state.authenticated || expectedGen !== state.sessionGen) return;
    const isOffline = Boolean(
      (ovRes && ovRes.networkError) || (logRes && logRes.networkError)
    );
    if (isOffline) {
      if (!state.adminOffline) {
        setState("adminOffline", true);
        showToast("Local Admin server unreachable — retrying automatically...", true);
      }
      return;
    }
    if (state.adminOffline) {
      setState("adminOffline", false);
      showToast("Reconnected to Local Admin server");
    }
    if (state.activeTab === "oauth") {
      await loadOAuthState();
    }
  } catch (_) {
    if (!state.adminOffline && state.authenticated && expectedGen === state.sessionGen) {
      setState("adminOffline", true);
      showToast("Local Admin server unreachable — retrying automatically...", true);
    }
  } finally {
    setState("pollInFlight", false);
  }
}
