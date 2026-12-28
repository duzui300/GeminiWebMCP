import { state, $, setState, setPendingActionInFlight, deletePendingActionInFlight } from "./state.js";
import { apiFetch, formatApiError } from "./api.js";
import { setBannerState, showToast, armOrConfirmAction, disarmButton, reconcileKeyedRows } from "./ui_helpers.js";
import { loadOverview } from "./overview.js";
import {
  formatRemaining,
  stopPendingCountdownTimer,
  applyCardInFlightState,
  reconcilePendingCovenants,
} from "./oauth_covenants.js";

export { formatRemaining, stopPendingCountdownTimer };

export async function loadOAuthState() {
  const res = await apiFetch("/api/oauth/state");
  if (!res.ok || !res.data) {
    setBannerState($("oauth-error-banner"), formatApiError(res, "Failed to load OAuth state"));
    const badge = $("oauth-source-badge");
    if (badge && res.data && res.data.error === "proxy_auth_error") {
      badge.textContent = "SOURCE: AUTH ERROR";
    }
    return;
  }
  setBannerState($("oauth-error-banner"), "");
  setState("oauthState", res.data);
  renderOAuthState(res.data);
}

function createEmptyTableRow(colSpan, text) {
  const tr = document.createElement("tr");
  tr.dataset.emptyRow = "1";
  const td = document.createElement("td");
  td.colSpan = colSpan;
  td.className = "empty-cell";
  td.textContent = text;
  tr.appendChild(td);
  return tr;
}

function createOAuthClientRow(cli) {
  if (cli._empty) return createEmptyTableRow(5, "No registered OAuth clients.");
  const tr = document.createElement("tr");
  const cid = String(cli.client_id || "");
  tr.setAttribute("data-client-id", cid);
  for (let i = 0; i < 4; i++) tr.appendChild(document.createElement("td"));
  const actTd = document.createElement("td");
  const revBtn = document.createElement("button");
  revBtn.type = "button";
  revBtn.className = "btn btn-eclipse-sm mono";
  revBtn.textContent = "Revoke Client";
  revBtn.addEventListener("click", () => revokeClient(cid, revBtn));
  actTd.appendChild(revBtn);
  tr.appendChild(actTd);
  return tr;
}

function updateOAuthClientRow(tr, cli) {
  if (cli._empty) return;
  const vals = [
    `${cli.client_name || "Unnamed"} (${cli.client_id})`,
    cli.auth_method || "—",
    cli.has_secret ? "CONFIGURED" : "PUBLIC",
    (cli.redirect_uris || []).join(", ") || "—",
  ];
  vals.forEach((v, idx) => {
    const td = tr.children[idx];
    if (td && td.textContent !== v) td.textContent = v;
  });
}

function createOAuthTokenRow(tok) {
  if (tok._empty) return createEmptyTableRow(7, "No active access or refresh tokens.");
  const tr = document.createElement("tr");
  const tid = String(tok.token_id || "");
  tr.setAttribute("data-token-id", tid);
  for (let i = 0; i < 6; i++) tr.appendChild(document.createElement("td"));
  const actTd = document.createElement("td");
  const revBtn = document.createElement("button");
  revBtn.type = "button";
  revBtn.className = "btn btn-eclipse-sm mono";
  revBtn.textContent = "Revoke";
  revBtn.addEventListener("click", () => revokeSingleToken(tid, revBtn));
  actTd.appendChild(revBtn);
  tr.appendChild(actTd);
  return tr;
}

function updateOAuthTokenRow(tr, tok) {
  if (tok._empty) return;
  const expiryLabel = tok.non_expiring ? "NON-EXPIRING" : formatRemaining(tok.expires_at);
  const vals = [
    tok.token_preview || "***",
    (tok.type || "").toUpperCase(),
    tok.client_id || "—",
    tok.resource || "/mcp",
    tok.scope || "—",
    expiryLabel,
  ];
  vals.forEach((v, idx) => {
    const td = tr.children[idx];
    if (!td) return;
    if (idx === 5 && tok.non_expiring) {
      const existingPill = td.querySelector(".state-pill");
      if (!existingPill || existingPill.textContent !== "NON-EXPIRING") {
        td.textContent = "";
        const pill = document.createElement("span");
        pill.className = "state-pill is-busy";
        pill.textContent = "NON-EXPIRING";
        td.appendChild(pill);
      }
    } else if (td.querySelector(".state-pill") || td.textContent !== v) {
      td.textContent = v;
    }
  });
}

function disarmRowButton(tr) {
  const btn = tr.querySelector("button");
  if (btn) disarmButton(btn);
}

export function renderOAuthState(data) {
  const isProxy = data.source === "proxy";
  $("oauth-source-badge").textContent = isProxy ? "SOURCE: LIVE PROXY" : "SOURCE: OFFLINE STORE";

  const pending = data.pending || [];
  const clients = data.clients || [];
  const tokens = data.tokens || [];
  $("oauth-pending-count").textContent = `${pending.length} pending`;
  $("oauth-clients-count").textContent = `${clients.length} clients`;
  $("oauth-tokens-count").textContent = `${tokens.length} tokens`;

  reconcilePendingCovenants($("oauth-pending-grid"), pending, handlePendingAction);
  reconcileKeyedRows($("oauth-clients-tbody"), clients.length === 0 ? [{ _empty: true }] : clients, {
    getKey: (cli) => (cli._empty ? "__empty__" : String(cli.client_id || "")),
    createRow: createOAuthClientRow,
    updateRow: updateOAuthClientRow,
    onRemove: disarmRowButton,
  });
  reconcileKeyedRows($("oauth-tokens-tbody"), tokens.length === 0 ? [{ _empty: true }] : tokens, {
    getKey: (tok) => (tok._empty ? "__empty__" : String(tok.token_id || "")),
    createRow: createOAuthTokenRow,
    updateRow: updateOAuthTokenRow,
    onRemove: disarmRowButton,
  });
}

export async function handlePendingAction(requestId, action) {
  if (state.pendingActionsInFlight.has(requestId)) return;
  setPendingActionInFlight(requestId, action);

  const grid = $("oauth-pending-grid");
  const card = grid ? grid.querySelector(`.covenant-card[data-request-id="${CSS.escape(requestId)}"]`) : null;
  if (card) {
    applyCardInFlightState(card, requestId);
  }

  try {
    const res = await apiFetch(`/api/oauth/pending/${encodeURIComponent(requestId)}/${action}`, {
      method: "POST",
      body: {},
    });
    deletePendingActionInFlight(requestId);
    if (res.ok && res.data) {
      if (card && card.isConnected) {
        card.dataset.exiting = "1";
        card.dataset.exitAction = action;
        card.classList.remove("is-sealing", "is-denying");
        card.classList.add(action === "approve" ? "is-sealed" : "is-denied");
      }
      showToast(`OAuth request ${action === "approve" ? "approved" : "denied"}`);
      const banner = $("oauth-redirect-banner");
      if (action === "approve" && res.data.redirect_url) {
        banner.classList.remove("hidden", "is-error");
        banner.textContent = `Approved Redirect URL: ${res.data.redirect_url}`;
      }
      await Promise.all([loadOAuthState(), loadOverview()]);
    } else {
      if (card && card.isConnected) {
        applyCardInFlightState(card, requestId);
      }
      showToast(formatApiError(res, `Failed to ${action}`), true);
    }
  } catch (err) {
    deletePendingActionInFlight(requestId);
    if (card && card.isConnected) {
      applyCardInFlightState(card, requestId);
    }
    showToast(`Failed to ${action}: ${err && err.message ? err.message : "network error"}`, true);
  }
}

async function runOAuthRevoke(path, body, okMsg, errMsg, buttonEl, confirmOpts) {
  const execute = async () => {
    const res = await apiFetch(path, { method: "POST", body });
    if (res.ok) {
      showToast(okMsg);
      await Promise.all([loadOAuthState(), loadOverview()]);
    } else {
      showToast(formatApiError(res, errMsg), true);
    }
  };
  if (buttonEl) {
    await armOrConfirmAction(buttonEl, { ...confirmOpts, onConfirm: execute });
  } else {
    await execute();
  }
}

export async function revokeClient(clientId, buttonEl = null) {
  await runOAuthRevoke(
    `/api/oauth/clients/${encodeURIComponent(clientId)}/revoke`,
    {},
    `Revoked client ${clientId}`,
    "Revoke failed",
    buttonEl,
    {
      confirmLabel: "Confirm Revoke?",
      busyLabel: "Revoking...",
      announceText: `Confirm revoking OAuth client ${clientId}. Click again to confirm or press Escape to cancel.`,
    }
  );
}

export async function revokeSingleToken(tokenId, buttonEl = null) {
  await runOAuthRevoke(
    "/api/oauth/tokens/revoke",
    { token_id: tokenId },
    "Token revoked",
    "Revoke failed",
    buttonEl,
    {
      confirmLabel: "Confirm Revoke?",
      busyLabel: "Revoking...",
      announceText: "Confirm revoking this OAuth token. Click again to confirm or press Escape to cancel.",
    }
  );
}

export async function revokeAllTokens(buttonEl = null) {
  await runOAuthRevoke(
    "/api/oauth/tokens/revoke",
    { all: true },
    "All active tokens revoked",
    "Revoke all failed",
    buttonEl,
    {
      confirmLabel: "Confirm Revoke All?",
      busyLabel: "Revoking...",
      announceText: "Confirm revoking all active OAuth tokens. Click again to confirm or press Escape to cancel.",
    }
  );
}
