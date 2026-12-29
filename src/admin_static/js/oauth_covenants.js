import { state, $, setState } from "./state.js";
import { armOrConfirmAction, disarmButton } from "./ui_helpers.js";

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

export function applyCardInFlightState(card, requestId) {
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

export function ensureEmptyPendingPlaceholder(grid) {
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

function restoreFocusAfterCovenantRemoval(grid, hadFocus) {
  if (!grid) return;
  const active = typeof document !== "undefined" ? document.activeElement : null;
  const body = typeof document !== "undefined" ? document.body : null;
  if (!hadFocus && active && active !== body) return;
  const remaining = Array.from(grid.querySelectorAll(".covenant-card")).filter(
    (c) => c.dataset && c.dataset.exitScheduled !== "1"
  );
  if (remaining.length > 0) {
    const nextTarget = remaining[0].querySelector(".btn-seal-approve, button") || remaining[0];
    if (nextTarget === remaining[0] && !nextTarget.hasAttribute("tabindex")) {
      nextTarget.setAttribute("tabindex", "-1");
    }
    if (typeof nextTarget.focus === "function") nextTarget.focus();
    return;
  }
  const fallback = $("oauth-pending-count") || grid;
  if (fallback) {
    if (typeof fallback.hasAttribute === "function" && !fallback.hasAttribute("tabindex")) {
      fallback.setAttribute("tabindex", "-1");
    }
    if (typeof fallback.focus === "function") fallback.focus();
  }
}

export function removeCovenantCardWithExit(card, grid) {
  const approveBtn = card.querySelector(".btn-seal-approve");
  if (approveBtn) disarmButton(approveBtn);
  if (card.dataset.exitScheduled === "1") return;

  const active = typeof document !== "undefined" ? document.activeElement : null;
  const hadFocus = Boolean(active && typeof card.contains === "function" && card.contains(active));
  const exitAction = card.dataset.exitAction || "";
  const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!exitAction || reduced) {
    card.remove();
    ensureEmptyPendingPlaceholder(grid);
    restoreFocusAfterCovenantRemoval(grid, hadFocus);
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
    restoreFocusAfterCovenantRemoval(grid, hadFocus);
  };
  const onEnd = (evt) => {
    if (evt.target === card) {
      finish();
    }
  };
  card.addEventListener("transitionend", onEnd);
  setTimeout(finish, 360);
}

function buildCovenantHeader() {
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
  return header;
}

function buildCovenantMeta() {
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
  return meta;
}

function buildCovenantActions(card, req, onPendingAction) {
  const actions = document.createElement("div");
  actions.className = "covenant-actions";

  const approveBtn = document.createElement("button");
  approveBtn.type = "button";
  approveBtn.className = "btn-seal-approve";
  approveBtn.dataset.covenantAction = "approve";
  approveBtn.textContent = "APPROVE";
  approveBtn.addEventListener("click", () => {
    if (typeof onPendingAction !== "function") return;
    if (card.dataset.trusted === "0") {
      const clientLabel = card.dataset.clientLabel || req.client_id || "this client";
      armOrConfirmAction(approveBtn, {
        confirmLabel: "CONFIRM?",
        busyLabel: "SEALING...",
        announceText: `Untrusted redirect host for ${clientLabel}. Click CONFIRM? again to approve, or press Escape to cancel.`,
        onConfirm: () => onPendingAction(req.request_id, "approve"),
      });
    } else {
      onPendingAction(req.request_id, "approve");
    }
  });

  const denyBtn = document.createElement("button");
  denyBtn.type = "button";
  denyBtn.className = "btn btn-eclipse-sm mono";
  denyBtn.dataset.covenantAction = "deny";
  denyBtn.textContent = "Deny";
  denyBtn.addEventListener("click", () => {
    if (typeof onPendingAction === "function") onPendingAction(req.request_id, "deny");
  });

  actions.appendChild(approveBtn);
  actions.appendChild(denyBtn);
  return actions;
}

export function createCovenantCard(req, onPendingAction) {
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

  inner.appendChild(buildCovenantHeader());
  inner.appendChild(buildCovenantMeta());
  inner.appendChild(buildCovenantActions(card, req, onPendingAction));
  card.appendChild(inner);
  return card;
}

function setAriaIfChanged(el, label) {
  if (el && el.getAttribute("aria-label") !== label) {
    el.setAttribute("aria-label", label);
  }
}

function extractRedirectHost(redirectUri) {
  if (!redirectUri) return "";
  try {
    return new URL(String(redirectUri)).host || String(redirectUri);
  } catch (_) {
    return String(redirectUri);
  }
}

function syncCovenantFields(card, req, isTrusted) {
  const redirectHost = extractRedirectHost(req.redirect_uri);
  const trustTag = isTrusted ? "TRUSTED" : "UNTRUSTED";
  const fieldValues = {
    resource: req.resource || "/mcp",
    client_id: req.client_id || "—",
    scope: req.scope || "—",
    pkce: req.code_challenge_method || "S256",
    redirect: redirectHost ? `${redirectHost} · ${trustTag}` : trustTag,
    expires_in: formatRemaining(req.expires_at),
  };

  Object.entries(fieldValues).forEach(([fieldKey, val]) => {
    const el = card.querySelector(`[data-field="${fieldKey}"]`);
    if (!el) return;
    if (el.textContent !== val) el.textContent = val;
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
}

export function updateCovenantCard(card, req) {
  const isTrusted = req.redirect_host_trusted !== false;
  card.classList.toggle("is-untrusted", !isTrusted);
  card.dataset.trusted = isTrusted ? "1" : "0";

  const cName = card.querySelector(".covenant-client");
  const nextClientName = req.client_name || req.client_id || "";
  card.dataset.clientLabel = nextClientName;
  if (cName && cName.textContent !== nextClientName) cName.textContent = nextClientName;

  setAriaIfChanged(card, `OAuth Covenant for ${nextClientName}`);
  setAriaIfChanged(card.querySelector(".btn-seal-approve"), `Approve OAuth request for ${nextClientName}`);
  setAriaIfChanged(card.querySelector("[data-covenant-action='deny']"), `Deny OAuth request for ${nextClientName}`);

  const cue = card.querySelector(".covenant-untrusted-cue");
  if (cue) cue.classList.toggle("hidden", isTrusted);

  syncCovenantFields(card, req, isTrusted);
  applyCardInFlightState(card, req.request_id);
}

export function reconcilePendingCovenants(grid, pending, onPendingAction) {
  if (!grid) return;
  if (pending.length === 0) {
    syncPendingCountdownTimer(false);
    const existingCards = Array.from(grid.querySelectorAll(".covenant-card"));
    if (existingCards.length > 0) {
      existingCards.forEach((card) => removeCovenantCardWithExit(card, grid));
    } else {
      ensureEmptyPendingPlaceholder(grid);
    }
    return;
  }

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
      card = createCovenantCard(req, onPendingAction);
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
