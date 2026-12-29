import { state, $, setState } from "./state.js";
import { makeEl, setHidden, setText, setDotClass } from "./simple_dom.js";
import { syncAstrolabeUnifiedStatus } from "./astrolabe.js";
import { reconcileKeyedRows } from "./ui_helpers.js";
import {
  statusMeta,
  formatSecondsLeft,
  pendingClientLabel,
  pendingResourceLabel,
  pendingScopeLabel,
  hostHintText,
} from "./simple_logic.js";

function extractRedirectHost(redirectUri) {
  const raw = String(redirectUri || "").trim();
  if (!raw) return "";
  try {
    return new URL(raw).host || raw;
  } catch (_) {
    return raw;
  }
}

export function renderSimpleStatus(home) {
  const pill = $("simple-status-pill");
  const meta = statusMeta(home && home.status);
  if (pill) {
    pill.classList.remove("is-ready", "is-waiting", "is-needs-action", "is-busy");
    pill.classList.add(meta.pillClass);
  }
  setDotClass("simple-status-dot", meta.dotClass);
  setText("simple-status-text", meta.label);
  syncAstrolabeUnifiedStatus(home && home.status ? meta.key : "");
}

export function renderSimpleConnect(home) {
  const h = home && typeof home === "object" ? home : {};
  const url = String(h.gemini_url || h.local_url || "");
  setText("simple-gemini-url", url || "Loading connect URL…");
  const copyBtn = $("simple-copy-url-btn");
  if (copyBtn) copyBtn.disabled = !url;
  setText("simple-host-hint", hostHintText(h));
  const fixRow = $("simple-host-fix-row");
  setHidden(fixRow, !(h.public_host_source === "tailscale_detected" && h.detected_public_host));
  const fixBtn = $("simple-host-fix-btn");
  if (fixBtn && h.detected_public_host) {
    fixBtn.textContent = `Enable detected hostname ${h.detected_public_host}`;
  }
}

function buildPendingItem(req) {
  const requestId = String(req.request_id || "");
  const item = makeEl("article", "simple-pending-item");
  item.dataset.requestId = requestId;
  const body = makeEl("div", "simple-pending-body");
  const clientEl = makeEl("div", "simple-pending-client");
  clientEl.dataset.role = "client";
  const metaEl = makeEl("div", "simple-pending-meta mono");
  metaEl.dataset.role = "meta";
  body.appendChild(clientEl);
  body.appendChild(metaEl);

  const actions = makeEl("div", "simple-pending-actions");
  const approve = makeEl("button", "btn btn-brass ceremonial", "Approve connection");
  approve.type = "button";
  approve.dataset.simplePendingAction = "approve";
  approve.dataset.requestId = requestId;
  const deny = makeEl("button", "btn btn-outline-sm mono", "Deny");
  deny.type = "button";
  deny.dataset.simplePendingAction = "deny";
  deny.dataset.requestId = requestId;
  actions.appendChild(approve);
  actions.appendChild(deny);

  item.appendChild(body);
  item.appendChild(actions);
  return item;
}

function updatePendingItem(item, req, busy) {
  const requestId = String(req.request_id || "");
  item.dataset.requestId = requestId;
  const clientEl = item.querySelector('[data-role="client"]');
  const clientLabel = pendingClientLabel(req);
  if (clientEl && clientEl.textContent !== clientLabel) {
    clientEl.textContent = clientLabel;
  }
  const redirectHost = extractRedirectHost(req && req.redirect_uri);
  const trustLabel = req && req.redirect_host_trusted === false ? "Unverified redirect host" : "Trusted redirect host";
  const meta = [
    `Resource ${pendingResourceLabel(req)}`,
    `Scope ${pendingScopeLabel(req)}`,
    redirectHost ? `Redirect ${redirectHost} (${trustLabel})` : trustLabel,
  ];
  if (req && req.expires_at) {
    const left = formatSecondsLeft(req.expires_at);
    if (left) meta.push(`Expires in ${left}`);
  }
  const metaText = meta.join(" · ");
  const metaEl = item.querySelector('[data-role="meta"]');
  if (metaEl && metaEl.textContent !== metaText) {
    metaEl.textContent = metaText;
  }
  const approve = item.querySelector('[data-simple-pending-action="approve"]');
  if (approve) {
    approve.dataset.requestId = requestId;
    approve.disabled = busy;
  }
  const deny = item.querySelector('[data-simple-pending-action="deny"]');
  if (deny) {
    deny.dataset.requestId = requestId;
    deny.disabled = busy;
  }
}

export function renderSimplePending(pendingList) {
  const card = $("simple-pending-card");
  const listEl = $("simple-pending-list");
  if (!card || !listEl) return;
  const pending = Array.isArray(pendingList) ? pendingList : [];
  const validPending = pending.filter((req) => Boolean(req && req.request_id));
  setText("simple-pending-count", String(validPending.length));
  if (validPending.length === 0) {
    reconcileKeyedRows(listEl, []);
    setHidden(card, true);
    return;
  }
  const busy = Boolean(state.simplePendingBusy);
  reconcileKeyedRows(listEl, validPending, {
    getKey: (req) => String(req.request_id),
    createRow: buildPendingItem,
    updateRow: (item, req) => updatePendingItem(item, req, busy),
  });
  setHidden(card, false);
}

export function renderSimpleHome(home) {
  setState("simpleHome", home || null);
  if (!home) {
    renderSimpleStatus(null);
    renderSimplePending([]);
    setText("simple-gemini-url", "Loading connect URL…");
    return;
  }
  renderSimpleStatus(home);
  renderSimpleConnect(home);
  renderSimplePending(home.pending || []);
}

export function renderSimpleHomeOffline() {
  const pill = $("simple-status-pill");
  if (pill) {
    pill.classList.remove("is-ready", "is-waiting", "is-needs-action");
    pill.classList.add("is-needs-action");
  }
  setDotClass("simple-status-dot", "dot-eclipse");
  setText("simple-status-text", "Needs attention");
  setText("simple-host-hint", "Local Admin cannot read status right now. Make sure the services are running.");
  syncAstrolabeUnifiedStatus("needs_action");
}
