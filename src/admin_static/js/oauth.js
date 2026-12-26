import { state, $, setState, setPendingActionInFlight, deletePendingActionInFlight } from "./state.js";
import { apiFetch, showToast, armOrConfirmAction, disarmButton, reconcileKeyedRows } from "./api.js";
import { loadOverview } from "./overview.js";

export async function loadOAuthState() {
  const res = await apiFetch("/api/oauth/state");
  if (!res.ok || !res.data) return;
  setState("oauthState", res.data);
  renderOAuthState(res.data);
}

export function formatRemaining(expiresAt) {
  if (!expiresAt) return "—";
  const diff = Math.max(0, Math.floor(expiresAt - Date.now() / 1000));
  if (diff === 0) return "EXPIRED";
  if (diff < 60) return `${diff}s`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ${diff % 60}s`;
  const hrs = Math.floor(diff / 3600);
  if (hrs < 48) return `${hrs}h ${Math.floor((diff % 3600) / 60)}m`;
  return `${Math.floor(hrs / 24)}d`;
}

export function stopPendingCountdownTimer() {
  if (state.oauthCountdownTimer) {
    clearInterval(state.oauthCountdownTimer);
    setState("oauthCountdownTimer", null);
  }
}

function tickPendingCardCountdowns() {
  const grid = $("oauth-pending-grid");
  if (!grid) return;
  const expiryEls = grid.querySelectorAll(".covenant-expiry[data-expires-at]");
  if (expiryEls.length === 0) {
    stopPendingCountdownTimer();
    return;
  }
  expiryEls.forEach((el) => {
    const exp = Number(el.dataset.expiresAt);
    const nextText = formatRemaining(exp);
    if (el.textContent !== nextText) {
      el.textContent = nextText;
    }
    el.classList.toggle("is-expired", nextText === "EXPIRED");
  });
}

function syncPendingCountdownTimer(hasPending) {
  if (!hasPending) {
    stopPendingCountdownTimer();
    return;
  }
  if (!state.oauthCountdownTimer) {
    setState("oauthCountdownTimer", setInterval(tickPendingCardCountdowns, 1000));
  }
}

function applyCardInFlightState(card, requestId) {
  if (card.dataset.exiting === "1") return;
  const inFlightAction = state.pendingActionsInFlight.get(requestId) || null;
  const approveBtn = card.querySelector(".btn-seal-approve");
  const denyBtn = card.querySelector("[data-covenant-action='deny']");
  if (!approveBtn || !denyBtn) return;

  const busy = Boolean(inFlightAction);
  approveBtn.disabled = busy;
  denyBtn.disabled = busy;
  approveBtn.classList.toggle("is-sealing", inFlightAction === "approve");
  card.classList.toggle("is-sealing", inFlightAction === "approve");
  card.classList.toggle("is-denying", inFlightAction === "deny");

  if (inFlightAction === "approve") {
    if (approveBtn.textContent !== "SEALING...") {
      approveBtn.textContent = "SEALING...";
    }
  } else if (approveBtn.dataset.armed !== "1") {
    if (approveBtn.textContent !== "APPROVE") {
      approveBtn.textContent = "APPROVE";
    }
  }
  const nextDenyText = inFlightAction === "deny" ? "DENYING..." : "Deny";
  if (denyBtn.textContent !== nextDenyText) {
    denyBtn.textContent = nextDenyText;
  }
}

function ensureEmptyPendingPlaceholder(grid) {
  if (!grid) return;
  const remainingCards = grid.querySelectorAll(".covenant-card");
  if (remainingCards.length > 0) return;
  const hasOnlyEmpty = grid.children.length === 1 && grid.firstElementChild.classList.contains("empty-cell");
  if (!hasOnlyEmpty) {
    grid.textContent = "";
    const div = document.createElement("div");
    div.className = "empty-cell mono";
    div.textContent = "No pending OAuth authorization requests.";
    grid.appendChild(div);
  }
}

function removeCovenantCardWithExit(card, grid) {
  const approveBtn = card.querySelector(".btn-seal-approve");
  if (approveBtn) disarmButton(approveBtn);
  if (card.dataset.exitScheduled === "1") return;

  const exitAction = card.dataset.exitAction || "";
  const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!exitAction || reduced) {
    card.remove();
    ensureEmptyPendingPlaceholder(grid);
    return;
  }

  card.dataset.exitScheduled = "1";
  card.classList.remove("is-sealing", "is-denying");
  card.classList.add(exitAction === "approve" ? "is-sealed" : "is-denied");

  let removed = false;
  const finish = () => {
    if (removed) return;
    removed = true;
    card.removeEventListener("transitionend", onEnd);
    card.remove();
    const pendingList = (state.oauthState && state.oauthState.pending) || [];
    if (pendingList.length === 0) {
      ensureEmptyPendingPlaceholder(grid);
    }
  };
  const onEnd = (evt) => {
    if (evt.target === card) {
      finish();
    }
  };
  card.addEventListener("transitionend", onEnd);
  setTimeout(finish, 360);
}

function createCovenantCard(req) {
  const card = document.createElement("article");
  card.className = "covenant-card";
  card.dataset.requestId = req.request_id;

  const inner = document.createElement("div");
  inner.className = "covenant-inner";

  ["star-tl", "star-tr", "star-bl", "star-br"].forEach((pos) => {
    const star = document.createElement("span");
    star.className = `covenant-star ${pos}`;
    star.setAttribute("aria-hidden", "true");
    star.textContent = "✦";
    inner.appendChild(star);
  });

  const header = document.createElement("div");
  header.className = "covenant-header";
  const hTitle = document.createElement("h5");
  hTitle.className = "covenant-title";
  hTitle.textContent = "COVENANT";
  const cName = document.createElement("div");
  cName.className = "covenant-client mono";
  const untrustedCue = document.createElement("div");
  untrustedCue.className = "covenant-untrusted-cue mono hidden";
  untrustedCue.textContent = "UNTRUSTED REDIRECT";
  header.appendChild(hTitle);
  header.appendChild(cName);
  header.appendChild(untrustedCue);

  const meta = document.createElement("div");
  meta.className = "covenant-meta mono";
  const rowKeys = [
    ["resource", "Resource"],
    ["client_id", "Client ID"],
    ["scope", "Scope"],
    ["pkce", "PKCE"],
    ["redirect", "Redirect"],
    ["expires_in", "Expires In"],
  ];
  rowKeys.forEach(([fieldKey, labelText]) => {
    const kv = document.createElement("div");
    kv.className = "covenant-kv";
    const kl = document.createElement("span");
    kl.className = "covenant-kv-label";
    kl.textContent = labelText;
    const kvv = document.createElement("span");
    kvv.className = "covenant-kv-val" + (fieldKey === "expires_in" ? " covenant-expiry" : "");
    kvv.dataset.field = fieldKey;
    kv.appendChild(kl);
    kv.appendChild(kvv);
    meta.appendChild(kv);
  });

  const actions = document.createElement("div");
  actions.className = "covenant-actions";

  const approveBtn = document.createElement("button");
  approveBtn.type = "button";
  approveBtn.className = "btn-seal-approve";
  approveBtn.dataset.covenantAction = "approve";
  approveBtn.textContent = "APPROVE";
  approveBtn.addEventListener("click", () => {
    if (card.dataset.trusted === "0") {
      const clientLabel = card.dataset.clientLabel || req.client_id || "this client";
      armOrConfirmAction(approveBtn, {
        confirmLabel: "CONFIRM?",
        busyLabel: "SEALING...",
        announceText: `Untrusted redirect host for ${clientLabel}. Click CONFIRM? again to approve, or press Escape to cancel.`,
        onConfirm: () => handlePendingAction(req.request_id, "approve"),
      });
    } else {
      handlePendingAction(req.request_id, "approve");
    }
  });

  const denyBtn = document.createElement("button");
  denyBtn.type = "button";
  denyBtn.className = "btn btn-eclipse-sm mono";
  denyBtn.dataset.covenantAction = "deny";
  denyBtn.textContent = "Deny";
  denyBtn.addEventListener("click", () => handlePendingAction(req.request_id, "deny"));

  actions.appendChild(approveBtn);
  actions.appendChild(denyBtn);

  inner.appendChild(header);
  inner.appendChild(meta);
  inner.appendChild(actions);
  card.appendChild(inner);
  return card;
}

function updateCovenantCard(card, req) {
  const isTrusted = req.redirect_host_trusted !== false;
  card.classList.toggle("is-untrusted", !isTrusted);
  card.dataset.trusted = isTrusted ? "1" : "0";

  const cName = card.querySelector(".covenant-client");
  const nextClientName = req.client_name || req.client_id || "";
  card.dataset.clientLabel = nextClientName;
  if (cName && cName.textContent !== nextClientName) {
    cName.textContent = nextClientName;
  }

  const cardAria = `OAuth Covenant for ${nextClientName}`;
  if (card.getAttribute("aria-label") !== cardAria) {
    card.setAttribute("aria-label", cardAria);
  }
  const approveBtn = card.querySelector(".btn-seal-approve");
  if (approveBtn) {
    const appAria = `Approve OAuth request for ${nextClientName}`;
    if (approveBtn.getAttribute("aria-label") !== appAria) {
      approveBtn.setAttribute("aria-label", appAria);
    }
  }
  const denyBtn = card.querySelector("[data-covenant-action='deny']");
  if (denyBtn) {
    const denAria = `Deny OAuth request for ${nextClientName}`;
    if (denyBtn.getAttribute("aria-label") !== denAria) {
      denyBtn.setAttribute("aria-label", denAria);
    }
  }

  const cue = card.querySelector(".covenant-untrusted-cue");
  if (cue) {
    cue.classList.toggle("hidden", isTrusted);
  }

  const fieldValues = {
    resource: req.resource || "/mcp",
    client_id: req.client_id || "—",
    scope: req.scope || "—",
    pkce: req.code_challenge_method || "S256",
    redirect: isTrusted ? "TRUSTED" : "UNTRUSTED",
    expires_in: formatRemaining(req.expires_at),
  };

  Object.entries(fieldValues).forEach(([fieldKey, val]) => {
    const el = card.querySelector(`[data-field="${fieldKey}"]`);
    if (!el) return;
    if (el.textContent !== val) {
      el.textContent = val;
    }
    if (fieldKey === "resource") {
      el.classList.add("text-brass");
    } else if (fieldKey === "redirect") {
      el.classList.toggle("text-eclipse", !isTrusted);
      el.title = req.redirect_uri || "";
    } else if (fieldKey === "expires_in") {
      el.dataset.expiresAt = String(req.expires_at || 0);
      el.classList.toggle("is-expired", val === "EXPIRED");
    }
  });

  applyCardInFlightState(card, req.request_id);
}

export function renderOAuthState(data) {
  const sourceBadge = $("oauth-source-badge");
  const isProxy = data.source === "proxy";
  sourceBadge.textContent = isProxy ? "SOURCE: LIVE PROXY" : "SOURCE: OFFLINE STORE";

  const pending = data.pending || [];
  const clients = data.clients || [];
  const tokens = data.tokens || [];

  $("oauth-pending-count").textContent = `${pending.length} pending`;
  $("oauth-clients-count").textContent = `${clients.length} clients`;
  $("oauth-tokens-count").textContent = `${tokens.length} tokens`;

  // Pending Tarot Covenant cards (keyed reconciliation by request_id)
  const grid = $("oauth-pending-grid");
  if (pending.length === 0) {
    syncPendingCountdownTimer(false);
    const existingCards = Array.from(grid.querySelectorAll(".covenant-card"));
    if (existingCards.length > 0) {
      existingCards.forEach((card) => removeCovenantCardWithExit(card, grid));
    } else {
      ensureEmptyPendingPlaceholder(grid);
    }
  } else {
    // Remove empty placeholder if present
    Array.from(grid.children).forEach((child) => {
      if (!child.classList.contains("covenant-card")) {
        child.remove();
      }
    });

    const existingCards = new Map();
    Array.from(grid.children).forEach((child) => {
      if (child.dataset && child.dataset.requestId) {
        existingCards.set(child.dataset.requestId, child);
      }
    });

    const activeIds = new Set();
    pending.forEach((req, idx) => {
      activeIds.add(req.request_id);
      let card = existingCards.get(req.request_id);
      if (!card) {
        card = createCovenantCard(req);
        const refNode = grid.children[idx] || null;
        grid.insertBefore(card, refNode);
      }
      updateCovenantCard(card, req);
    });

    // Remove cards no longer pending
    existingCards.forEach((card, reqId) => {
      if (!activeIds.has(reqId)) {
        removeCovenantCardWithExit(card, grid);
      }
    });

    syncPendingCountdownTimer(true);
  }

  // Registered Clients (keyed reconciliation by client_id)
  const cTbody = $("oauth-clients-tbody");
  const clientItems = clients.length === 0 ? [{ _empty: true }] : clients;
  reconcileKeyedRows(cTbody, clientItems, {
    getKey: (cli) => (cli._empty ? "__empty__" : String(cli.client_id || "")),
    createRow: (cli) => {
      const tr = document.createElement("tr");
      if (cli._empty) {
        tr.dataset.emptyRow = "1";
        const td = document.createElement("td");
        td.colSpan = 5;
        td.className = "empty-cell";
        td.textContent = "No registered OAuth clients.";
        tr.appendChild(td);
        return tr;
      }
      const cid = String(cli.client_id || "");
      tr.setAttribute("data-client-id", cid);
      for (let i = 0; i < 4; i++) {
        tr.appendChild(document.createElement("td"));
      }
      const actTd = document.createElement("td");
      const revBtn = document.createElement("button");
      revBtn.type = "button";
      revBtn.className = "btn btn-eclipse-sm mono";
      revBtn.textContent = "Revoke Client";
      revBtn.addEventListener("click", () => revokeClient(cid, revBtn));
      actTd.appendChild(revBtn);
      tr.appendChild(actTd);
      return tr;
    },
    updateRow: (tr, cli) => {
      if (cli._empty) return;
      const vals = [
        `${cli.client_name || "Unnamed"} (${cli.client_id})`,
        cli.auth_method || "—",
        cli.has_secret ? "CONFIGURED" : "PUBLIC",
        (cli.redirect_uris || []).join(", ") || "—",
      ];
      vals.forEach((v, cellIdx) => {
        const td = tr.children[cellIdx];
        if (td && td.textContent !== v) {
          td.textContent = v;
        }
      });
    },
    onRemove: (tr) => {
      const btn = tr.querySelector("button");
      if (btn) disarmButton(btn);
    },
  });

  // Active Tokens (keyed reconciliation by token_id)
  const tTbody = $("oauth-tokens-tbody");
  const tokenItems = tokens.length === 0 ? [{ _empty: true }] : tokens;
  reconcileKeyedRows(tTbody, tokenItems, {
    getKey: (tok) => (tok._empty ? "__empty__" : String(tok.token_id || "")),
    createRow: (tok) => {
      const tr = document.createElement("tr");
      if (tok._empty) {
        tr.dataset.emptyRow = "1";
        const td = document.createElement("td");
        td.colSpan = 7;
        td.className = "empty-cell";
        td.textContent = "No active access or refresh tokens.";
        tr.appendChild(td);
        return tr;
      }
      const tid = String(tok.token_id || "");
      tr.setAttribute("data-token-id", tid);
      for (let i = 0; i < 6; i++) {
        tr.appendChild(document.createElement("td"));
      }
      const actTd = document.createElement("td");
      const revBtn = document.createElement("button");
      revBtn.type = "button";
      revBtn.className = "btn btn-eclipse-sm mono";
      revBtn.textContent = "Revoke";
      revBtn.addEventListener("click", () => revokeSingleToken(tid, revBtn));
      actTd.appendChild(revBtn);
      tr.appendChild(actTd);
      return tr;
    },
    updateRow: (tr, tok) => {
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
      vals.forEach((v, cellIdx) => {
        const td = tr.children[cellIdx];
        if (!td) return;
        if (cellIdx === 5 && tok.non_expiring) {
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
    },
    onRemove: (tr) => {
      const btn = tr.querySelector("button");
      if (btn) disarmButton(btn);
    },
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
      showToast((res.data && (res.data.detail || res.data.error)) || `Failed to ${action}`, true);
    }
  } catch (err) {
    deletePendingActionInFlight(requestId);
    if (card && card.isConnected) {
      applyCardInFlightState(card, requestId);
    }
    showToast(`Failed to ${action}: ${err && err.message ? err.message : "network error"}`, true);
  }
}

export async function revokeClient(clientId, buttonEl = null) {
  const execute = async () => {
    const res = await apiFetch(`/api/oauth/clients/${encodeURIComponent(clientId)}/revoke`, {
      method: "POST",
      body: {},
    });
    if (res.ok) {
      showToast(`Revoked client ${clientId}`);
      await Promise.all([loadOAuthState(), loadOverview()]);
    } else {
      showToast((res.data && (res.data.detail || res.data.error)) || "Revoke failed", true);
    }
  };
  if (buttonEl) {
    await armOrConfirmAction(buttonEl, {
      confirmLabel: "Confirm Revoke?",
      busyLabel: "Revoking...",
      announceText: `Confirm revoking OAuth client ${clientId}. Click again to confirm or press Escape to cancel.`,
      onConfirm: execute,
    });
  } else {
    await execute();
  }
}

export async function revokeSingleToken(tokenId, buttonEl = null) {
  const execute = async () => {
    const res = await apiFetch("/api/oauth/tokens/revoke", {
      method: "POST",
      body: { token_id: tokenId },
    });
    if (res.ok) {
      showToast("Token revoked");
      await Promise.all([loadOAuthState(), loadOverview()]);
    } else {
      showToast((res.data && (res.data.detail || res.data.error)) || "Revoke failed", true);
    }
  };
  if (buttonEl) {
    await armOrConfirmAction(buttonEl, {
      confirmLabel: "Confirm Revoke?",
      busyLabel: "Revoking...",
      announceText: "Confirm revoking this OAuth token. Click again to confirm or press Escape to cancel.",
      onConfirm: execute,
    });
  } else {
    await execute();
  }
}

export async function revokeAllTokens(buttonEl = null) {
  const execute = async () => {
    const res = await apiFetch("/api/oauth/tokens/revoke", {
      method: "POST",
      body: { all: true },
    });
    if (res.ok) {
      showToast("All active tokens revoked");
      await Promise.all([loadOAuthState(), loadOverview()]);
    } else {
      showToast((res.data && (res.data.detail || res.data.error)) || "Revoke all failed", true);
    }
  };
  if (buttonEl) {
    await armOrConfirmAction(buttonEl, {
      confirmLabel: "Confirm Revoke All?",
      busyLabel: "Revoking...",
      announceText: "Confirm revoking all active OAuth tokens. Click again to confirm or press Escape to cancel.",
      onConfirm: execute,
    });
  } else {
    await execute();
  }
}
