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
