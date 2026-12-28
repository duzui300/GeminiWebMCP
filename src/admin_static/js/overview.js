import { state, $, setState } from "./state.js";
import { apiFetch } from "./api.js";
import { updateTabBarOverflow, reconcileKeyedRows } from "./ui_helpers.js";
import { updateTesterEndpointPreview, resetTesterServerState } from "./tester.js";
import { jumpToFaultLogs } from "./logs.js";
import {
  renderAstrolabe,
  updateOuterOAuthArc,
  startDialTimer,
  stopDialTimer,
  hideRunePopover,
  setAstrolabeHandlers,
} from "./astrolabe.js";
import { computeLunarPhase, renderCelestialAlmanac } from "./almanac.js";

export {
  renderAstrolabe,
  updateOuterOAuthArc,
  startDialTimer,
  stopDialTimer,
  hideRunePopover,
  computeLunarPhase,
  renderCelestialAlmanac,
};

let tabActivator = null;

setAstrolabeHandlers({
  getSelectedServerHealth,
  selectWorkerSlot,
  setWorkerRowHover,
  jumpToFaultLogs,
});

export function setTabActivator(fn) {
  tabActivator = typeof fn === "function" ? fn : null;
}

export async function loadOverview() {
  const res = await apiFetch("/api/overview");
  if (!res.ok || !res.data) return res;
  setState("overview", res.data);
  renderTopBar(res.data);
  renderAstrolabe(res.data);
  renderWorkersAndSessions(res.data);
  updateSetupReadinessBanner();
  updateTesterEndpointPreview();
  return res;
}

export function updateSetupReadinessBanner() {
  const banner = $("setup-readiness-banner");
  if (!banner) return;
  const ov = state.overview;
  const srvData = state.serversData;
  const notices = [];

  if (ov && ov.registry_error) {
    notices.push(`Registry error: ${ov.registry_error}`);
  }
  if (srvData && srvData.synthetic) {
    notices.push("Synthetic fallback registry active (save a server to persist mcp_servers.json).");
  }
  const pubHost = (ov && ov.isolation && ov.isolation.public_host) || "";
  if (ov && !pubHost) {
    notices.push("MCP_PUBLIC_HOST is unset (loopback-only URLs active).");
  }
  if (ov && ov.oauth && ov.oauth.proxy_auth_error) {
    notices.push(ov.oauth.proxy_auth_error);
  }

  banner.textContent = "";
  if (notices.length === 0) {
    banner.classList.add("hidden");
    return;
  }

  const msgSpan = document.createElement("span");
  msgSpan.textContent = notices.join(" · ");

  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = "btn btn-brass-outline-sm mono";
  btn.textContent = "Open Readiness & Doctor";
  btn.addEventListener("click", () => {
    if (tabActivator) tabActivator("diagnostics");
  });

  banner.appendChild(msgSpan);
  banner.appendChild(btn);
  banner.classList.remove("hidden");
}

function setProxyTopBarBadge(iso, proxyBind, proxyPort, proxyAuthError) {
  let text = `${proxyPort} ISOLATED`;
  let title = `Port ${proxyPort} Tunnel Isolated (${proxyBind})`;
  if (!iso.proxy_reachable) {
    text = `${proxyPort} OFFLINE`;
    title = `Port ${proxyPort} Offline (${proxyBind})`;
  } else if (proxyAuthError) {
    text = `${proxyPort} AUTH ERR`;
    title = `Port ${proxyPort} Auth Error (${proxyBind}): ${proxyAuthError}`;
  }
  $("badge-proxy-text").textContent = text;
  if ($("badge-tunnel-isolated")) $("badge-tunnel-isolated").title = title;
  $("dot-proxy").className = "badge-dot " + (iso.proxy_reachable && !proxyAuthError ? "dot-brass" : "dot-eclipse");
}

function renderTopBarBadges(iso, proxyAuthError) {
  const adminBind = iso.admin_bind || "127.0.0.1:8030";
  const proxyBind = iso.proxy_bind || "127.0.0.1:8020";
  const bridgeBind = iso.bridge_bind || "127.0.0.1:8010";
  const adminPort = adminBind.split(":").pop();
  const proxyPort = proxyBind.split(":").pop();
  const bridgePort = bridgeBind.split(":").pop();

  $("badge-admin-text").textContent = `SEALED :${adminPort}`;
  if ($("badge-admin-sealed")) $("badge-admin-sealed").title = `SEALED ${adminBind} Local Only`;
  setProxyTopBarBadge(iso, proxyBind, proxyPort, proxyAuthError);

  const bridgeOk = Boolean(iso.bridge_reachable);
  $("badge-bridge-text").textContent = `${bridgePort} ${bridgeOk ? "OK" : "OFFLINE"}`;
  if ($("badge-bridge-health")) $("badge-bridge-health").title = `BRIDGE ${bridgeBind} ${bridgeOk ? "SEALED" : "OFFLINE"}`;
  $("dot-bridge").className = `badge-dot ${bridgeOk ? "dot-brass" : "dot-eclipse"}`;

  const faultCount = (!iso.proxy_reachable || proxyAuthError ? 1 : 0) + (bridgeOk ? 0 : 1);
  if ($("status-summary-dot")) $("status-summary-dot").className = `badge-dot ${faultCount === 0 ? "dot-brass" : "dot-eclipse"}`;
  if ($("status-summary-text")) $("status-summary-text").textContent = faultCount === 0 ? "ALL OK" : `${faultCount} FAULT${faultCount > 1 ? "S" : ""}`;
}

function reconcileSwitcherOptions(switcher, desiredOpts) {
  const existingOpts = Array.from(switcher.options);
  const unchanged =
    existingOpts.length === desiredOpts.length &&
    desiredOpts.every((d, i) => existingOpts[i].value === d.value && existingOpts[i].textContent === d.text);
  if (unchanged) return;
  const existingByVal = new Map(existingOpts.map((o) => [o.value, o]));
  const desiredVals = new Set(desiredOpts.map((d) => d.value));
  existingOpts.forEach((o) => { if (!desiredVals.has(o.value)) o.remove(); });
  desiredOpts.forEach((d, idx) => {
    let opt = existingByVal.get(d.value);
    if (!opt) {
      opt = document.createElement("option");
      opt.value = d.value;
    }
    if (opt.textContent !== d.text) opt.textContent = d.text;
    const refNode = switcher.options[idx] || null;
    if (opt !== refNode) switcher.insertBefore(opt, refNode);
  });
}

function renderServerSwitcher(ov) {
  const switcher = $("mcp-switcher");
  const servers = ov.servers || [];
  const bundles = ov.bundles || [];
  const enabledCount = servers.filter((s) => s.enabled !== false).length;
  const effectiveMode = String(ov.effective_aggregate_mode || ov.aggregate_mode || "auto").toLowerCase();
  const showAggregated = typeof ov.aggregate_active === "boolean"
    ? ov.aggregate_active
    : (effectiveMode !== "default" && (effectiveMode === "aggregated" || enabledCount >= 2));

  const validValues = new Set(servers.map((s) => s.id));
  if (showAggregated) validValues.add("__aggregate__");
  bundles.forEach((b) => validValues.add(b.id));

  const prevSelected = state.selectedServerId;
  if (!validValues.has(state.selectedServerId)) {
    setState("selectedServerId", ov.default_server || (servers[0] ? servers[0].id : "default"));
    if (prevSelected !== state.selectedServerId) {
      setState("selectedWorkerSlot", null);
      resetTesterServerState();
    }
  }

  const desiredOpts = [];
  if (showAggregated) desiredOpts.push({ value: "__aggregate__", text: "/mcp (aggregated)" });
  if (servers.length === 0) desiredOpts.push({ value: "default", text: "/mcp/default" });
  else servers.forEach((srv) => desiredOpts.push({ value: srv.id, text: `/mcp/${srv.id}${srv.is_default ? " (default)" : ""}` }));
  bundles.forEach((b) => desiredOpts.push({ value: b.id, text: `/mcp/${b.id} (bundle)` }));

  reconcileSwitcherOptions(switcher, desiredOpts);
  if (switcher.value !== state.selectedServerId) switcher.value = state.selectedServerId;
}

export function renderTopBar(ov) {
  const iso = ov.isolation || {};
  const oauth = ov.oauth || {};
  renderTopBarBadges(iso, oauth.proxy_auth_error || "");
  renderServerSwitcher(ov);

  const pendingCount = oauth.pending_count || 0;
  const badge = $("tab-oauth-badge");
  badge.textContent = String(pendingCount);
  badge.classList.toggle("hidden", pendingCount === 0);
  window.requestAnimationFrame(updateTabBarOverflow);
}

export function synthesizeCombinedHealth(bridgeServers, memberIds) {
  const workers = [];
  const sessions = [];
  let poolSize = 0;
  let activeSessions = 0;
  memberIds.forEach((sid) => {
    const sh = bridgeServers[sid];
    if (!sh) return;
    const srvWorkers = Array.isArray(sh.workers) ? sh.workers : [];
    const srvPool = Number(sh.pool_size) || srvWorkers.length;
    poolSize += srvPool;
    srvWorkers.forEach((w, idx) => {
      const slotNum = w.slot !== undefined ? w.slot : idx;
      workers.push(
        Object.assign({}, w, {
          slot: slotNum,
          _server_id: sid,
          _worker_key: `${sid}:${slotNum}`,
        })
      );
    });
    const srvSessions = Array.isArray(sh.sessions) ? sh.sessions : [];
    srvSessions.forEach((s) => {
      sessions.push(Object.assign({}, s, { _server_id: sid }));
    });
    const rawCount = Number(sh.active_sessions);
    activeSessions += Number.isFinite(rawCount) ? rawCount : srvSessions.length;
  });
  return {
    combined: true,
    pool_size: poolSize,
    active_sessions: activeSessions,
    workers,
    sessions,
  };
}

export function getSelectedServerHealth(ov) {
  const bridge = ov && ov.bridge;
  if (!bridge) return null;
  const bridgeServers = bridge.servers || {};
  if (state.selectedServerId === "__aggregate__") {
    const enabledServers = (ov.servers || [])
      .filter((s) => s.enabled !== false)
      .map((s) => s.id);
    const memberIds = enabledServers.length > 0 ? enabledServers : Object.keys(bridgeServers);
    return synthesizeCombinedHealth(bridgeServers, memberIds);
  }
  const bundle = (ov.bundles || []).find((b) => b.id === state.selectedServerId);
  if (bundle && Array.isArray(bundle.servers)) {
    return synthesizeCombinedHealth(bridgeServers, bundle.servers);
  }
  if (bridgeServers[state.selectedServerId]) {
    return bridgeServers[state.selectedServerId];
  }
  if (bridge.default_server && bridgeServers[bridge.default_server]) {
    return bridgeServers[bridge.default_server];
  }
  return bridge;
}


export function setWorkerRowHover(workerKey, hovered) {
  const tbody = $("workers-tbody");
  if (!tbody) return;
  const keyStr = String(workerKey);
  tbody.querySelectorAll("tr[data-worker-key]").forEach((row) => {
    if (row.dataset.workerKey === keyStr) {
      row.classList.toggle("is-hovered", hovered);
    }
  });
}

export function selectWorkerSlot(workerKey, { scrollIntoView = true } = {}) {
  const keyStr = String(workerKey);
  setState("selectedWorkerSlot", keyStr);

  const workersGroup = $("svg-worker-runes");
  if (workersGroup) {
    workersGroup.querySelectorAll(".worker-rune").forEach((g) => {
      g.classList.toggle("is-selected", g.dataset.workerKey === keyStr);
    });
  }

  if (state.activeTab !== "workers" && tabActivator) {
    tabActivator("workers");
  }

  const tbody = $("workers-tbody");
  if (tbody) {
    let targetRow = null;
    tbody.querySelectorAll("tr[data-worker-key]").forEach((tr) => {
      const isMatch = tr.dataset.workerKey === keyStr;
      tr.classList.toggle("is-selected", isMatch);
      if (isMatch) targetRow = tr;
    });
    if (targetRow && scrollIntoView) {
      const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      targetRow.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "nearest" });
    }
  }
}


function createBridgeUnreachableRow(headText) {
  const tr = document.createElement("tr");
  tr.dataset.emptyState = "unreachable";
  const td = document.createElement("td");
  td.colSpan = 9;
  td.className = "empty-cell bridge-unreachable-cell";
  const wrap = document.createElement("div");
  wrap.className = "bridge-unreachable-box";
  const head = document.createElement("div");
  head.className = "text-eclipse bridge-unreachable-head";
  head.textContent = headText;
  const hint = document.createElement("div");
  hint.className = "bridge-unreachable-hint text-muted";
  hint.textContent = "Next steps: Start the local bridge (`python3 src/bridge.py`), check port 8010 parity, or run Readiness & Doctor.";
  const actions = document.createElement("div");
  actions.className = "action-row";
  const diagBtn = document.createElement("button");
  diagBtn.type = "button";
  diagBtn.className = "btn btn-brass-outline-sm mono";
  diagBtn.textContent = "Open Readiness & Doctor";
  diagBtn.addEventListener("click", () => { if (tabActivator) tabActivator("diagnostics"); });
  actions.appendChild(diagBtn);
  wrap.appendChild(head);
  wrap.appendChild(hint);
  wrap.appendChild(actions);
  td.appendChild(wrap);
  tr.appendChild(td);
  return tr;
}

function createWorkerRow(w, idx) {
  if (w._placeholder === "unreachable") return createBridgeUnreachableRow(w.headText);
  const tr = document.createElement("tr");
  if (w._placeholder === "empty") {
    tr.dataset.emptyState = "empty";
    const td = document.createElement("td");
    td.colSpan = 9;
    td.className = "empty-cell";
    td.textContent = "No worker slots spawned yet (lazy pool).";
    tr.appendChild(td);
    return tr;
  }
  const slotNum = w.slot !== undefined ? w.slot : idx;
  tr.dataset.workerKey = w._worker_key || `${w._server_id || state.selectedServerId}:${slotNum}`;
  tr.dataset.slot = String(slotNum);
  for (let c = 0; c < 9; c++) {
    const td = document.createElement("td");
    if (c === 2) {
      const span = document.createElement("span");
      span.className = "state-pill";
      td.appendChild(span);
    }
    tr.appendChild(td);
  }
  const onJump = () => {
    if (tr.dataset.fault === "1") jumpToFaultLogs(Number(tr.dataset.slot), tr.dataset.pid ? Number(tr.dataset.pid) : null);
  };
  tr.addEventListener("click", onJump);
  tr.addEventListener("keydown", (evt) => {
    if (tr.dataset.fault === "1" && (evt.key === "Enter" || evt.key === " ")) { evt.preventDefault(); onJump(); }
  });
  return tr;
}

function applyFaultRowAccessibility(tr, isFault, slotDisplay) {
  tr.dataset.fault = isFault ? "1" : "0";
  tr.classList.toggle("is-fault-row", isFault);
  if (isFault) {
    if (tr.getAttribute("tabindex") !== "0") tr.setAttribute("tabindex", "0");
    if (tr.getAttribute("role") !== "button") tr.setAttribute("role", "button");
    const aria = `Inspect bridge error logs for faulted ${slotDisplay}`;
    if (tr.getAttribute("aria-label") !== aria) tr.setAttribute("aria-label", aria);
    tr.title = "Click or press Enter to filter Wire Log to Bridge · ERROR";
  } else {
    tr.removeAttribute("tabindex");
    tr.removeAttribute("role");
    tr.removeAttribute("aria-label");
    tr.removeAttribute("title");
  }
}

function computeWorkerRowCells(w, slotDisplay, isFault, isBusy) {
  let stateText = "COLD";
  if (isFault) stateText = "FAULT · LOGS";
  else if (isBusy) stateText = "BUSY";
  else if (w.alive) stateText = w.initialized ? "IDLE" : "INIT";
  const pillClass = isFault ? "state-pill is-error" : (isBusy ? "state-pill is-busy" : "state-pill");
  const ageText = w.last_rpc_age_s != null ? `${Number(w.last_rpc_age_s).toFixed(1)}s` : "—";
  const cells = [
    slotDisplay,
    w.pid ? String(w.pid) : "—",
    stateText,
    String(w.in_flight || 0),
    String(w.active_streams || 0),
    ageText,
    String(w.total_requests || 0),
    String(w.restarts || 0),
    w.protocol_version || "—",
  ];
  return { cells, pillClass };
}

function updateWorkerRow(tr, w, idx, isCombined) {
  if (w._placeholder) {
    if (w._placeholder === "unreachable") {
      const headEl = tr.querySelector(".bridge-unreachable-head");
      if (headEl && headEl.textContent !== w.headText) headEl.textContent = w.headText;
    }
    return;
  }
  const slotNum = w.slot !== undefined ? w.slot : idx;
  const workerKey = w._worker_key || `${w._server_id || state.selectedServerId}:${slotNum}`;
  tr.dataset.workerKey = workerKey;
  tr.dataset.slot = String(slotNum);
  tr.dataset.pid = w.pid ? String(w.pid) : "";
  tr.classList.toggle("is-selected", state.selectedWorkerSlot === workerKey);

  const isBusy = (w.in_flight || 0) > 0 || (w.active_streams || 0) > 0;
  const isFault = Boolean(!w.alive && w.pid);
  const slotDisplay = isCombined && w._server_id ? `${w._server_id} · SLOT_${String(slotNum).padStart(2, "0")}` : `SLOT_${String(slotNum).padStart(2, "0")}`;
  applyFaultRowAccessibility(tr, isFault, slotDisplay);

  const { cells, pillClass } = computeWorkerRowCells(w, slotDisplay, isFault, isBusy);
  cells.forEach((val, cellIdx) => {
    const td = tr.children[cellIdx];
    if (!td) return;
    if (cellIdx === 2 && td.firstElementChild) {
      if (td.firstElementChild.className !== pillClass) td.firstElementChild.className = pillClass;
      if (td.firstElementChild.textContent !== val) td.firstElementChild.textContent = val;
    } else if (td.textContent !== val) {
      td.textContent = val;
    }
  });
}

function renderSessionsTable(sessionsTbody, sessions, isCombined) {
  $("sessions-meta").textContent = `${sessions.length} active`;
  sessionsTbody.textContent = "";
  if (sessions.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 5;
    td.className = "empty-cell";
    td.textContent = "No active virtual sessions.";
    tr.appendChild(td);
    sessionsTbody.appendChild(tr);
    return;
  }
  sessions.forEach((s) => {
    const tr = document.createElement("tr");
    const slotLabel = s.worker_id !== undefined
      ? (isCombined && s._server_id ? `${s._server_id} · SLOT_${String(s.worker_id).padStart(2, "0")}` : `SLOT_${String(s.worker_id).padStart(2, "0")}`)
      : (isCombined && s._server_id ? s._server_id : "—");
    const vals = [
      s.session_id || s.id || "***",
      slotLabel,
      s.age_s !== undefined ? `${Number(s.age_s).toFixed(1)}s` : "—",
      s.idle_s !== undefined ? `${Number(s.idle_s).toFixed(1)}s` : "—",
      String(s.sse_queues !== undefined ? s.sse_queues : (s.active_streams || 0)),
    ];
    vals.forEach((v) => { const td = document.createElement("td"); td.textContent = v; tr.appendChild(td); });
    sessionsTbody.appendChild(tr);
  });
}

export function renderWorkersAndSessions(ov) {
  const srvHealth = getSelectedServerHealth(ov);
  const isCombined = Boolean(srvHealth && srvHealth.combined);
  const workers = (srvHealth && Array.isArray(srvHealth.workers)) ? srvHealth.workers : [];
  const poolSize = (srvHealth && srvHealth.pool_size) || workers.length;
  const routeLabel = state.selectedServerId === "__aggregate__" ? "/mcp (aggregated)" : `/mcp/${state.selectedServerId}`;
  $("workers-meta").textContent = `${routeLabel} · ${poolSize} slots`;

  let workerItems;
  if (!ov.isolation || !ov.isolation.bridge_reachable) {
    const bridgeBind = (ov.isolation && ov.isolation.bridge_bind) || "127.0.0.1:8010";
    workerItems = [{ _placeholder: "unreachable", headText: `Bridge unreachable at ${bridgeBind} (${ov.bridge_error || "connection refused"})` }];
  } else {
    workerItems = workers.length === 0 ? [{ _placeholder: "empty" }] : workers;
  }

  reconcileKeyedRows($("workers-tbody"), workerItems, {
    getKey: (w, idx) => (w._placeholder ? `__placeholder__:${w._placeholder}` : (w._worker_key || `${w._server_id || state.selectedServerId}:${w.slot !== undefined ? w.slot : idx}`)),
    createRow: createWorkerRow,
    updateRow: (tr, w, idx) => updateWorkerRow(tr, w, idx, isCombined),
  });

  const sessions = (srvHealth && Array.isArray(srvHealth.sessions)) ? srvHealth.sessions : [];
  renderSessionsTable($("sessions-tbody"), sessions, isCombined);
}
