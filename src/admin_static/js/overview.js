import { state, $, SVG_NS } from "./state.js";
import { apiFetch } from "./api.js";
import { updateTesterEndpointPreview } from "./tester.js";
import { jumpToFaultLogs } from "./logs.js";

const OUTER_RING_RADIUS = 160;
const OUTER_CIRC = 2 * Math.PI * OUTER_RING_RADIUS;

let tabActivator = null;

export function setTabActivator(fn) {
  tabActivator = typeof fn === "function" ? fn : null;
}

export async function loadOverview() {
  const res = await apiFetch("/api/overview");
  if (!res.ok || !res.data) return;
  state.overview = res.data;
  renderTopBar(res.data);
  renderAstrolabe(res.data);
  renderWorkersAndSessions(res.data);
  updateSetupReadinessBanner();
  updateTesterEndpointPreview();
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

export function renderTopBar(ov) {
  const iso = ov.isolation || {};
  const adminBind = iso.admin_bind || "127.0.0.1:8030";
  const proxyBind = iso.proxy_bind || "127.0.0.1:8020";
  const bridgeBind = iso.bridge_bind || "127.0.0.1:8010";
  const adminPort = adminBind.split(":").pop();
  const proxyPort = proxyBind.split(":").pop();
  const bridgePort = bridgeBind.split(":").pop();

  $("badge-admin-text").textContent = `SEALED :${adminPort}`;
  const adminBadge = $("badge-admin-sealed");
  if (adminBadge) {
    adminBadge.title = `SEALED ${adminBind} Local Only`;
  }

  $("badge-proxy-text").textContent = iso.proxy_reachable
    ? `${proxyPort} ISOLATED`
    : `${proxyPort} OFFLINE`;
  const proxyBadge = $("badge-tunnel-isolated");
  if (proxyBadge) {
    proxyBadge.title = iso.proxy_reachable
      ? `Port ${proxyPort} Tunnel Isolated (${proxyBind})`
      : `Port ${proxyPort} Offline (${proxyBind})`;
  }
  const dotProxy = $("dot-proxy");
  dotProxy.className = "badge-dot " + (iso.proxy_reachable ? "dot-brass" : "dot-eclipse");

  $("badge-bridge-text").textContent = iso.bridge_reachable
    ? `${bridgePort} OK`
    : `${bridgePort} OFFLINE`;
  const bridgeBadge = $("badge-bridge-health");
  if (bridgeBadge) {
    bridgeBadge.title = iso.bridge_reachable
      ? `BRIDGE ${bridgeBind} SEALED`
      : `BRIDGE ${bridgeBind} OFFLINE`;
  }
  const dotBridge = $("dot-bridge");
  dotBridge.className = "badge-dot " + (iso.bridge_reachable ? "dot-brass" : "dot-eclipse");

  // Mobile/widget aggregate health summary button
  const faultCount = (iso.proxy_reachable ? 0 : 1) + (iso.bridge_reachable ? 0 : 1);
  const summaryDot = $("status-summary-dot");
  const summaryText = $("status-summary-text");
  if (summaryDot) {
    summaryDot.className = "badge-dot " + (faultCount === 0 ? "dot-brass" : "dot-eclipse");
  }
  if (summaryText) {
    summaryText.textContent = faultCount === 0 ? "ALL OK" : `${faultCount} FAULT${faultCount > 1 ? "S" : ""}`;
  }

  // Populate server selector (aggregated /mcp, individual servers, and virtual bundles)
  const switcher = $("mcp-switcher");
  const servers = ov.servers || [];
  const bundles = ov.bundles || [];
  const enabledCount = servers.filter((s) => s.enabled !== false).length;
  const showAggregated = enabledCount >= 2 || ov.aggregate_mode === "aggregated";

  const validValues = new Set(servers.map((s) => s.id));
  if (showAggregated) validValues.add("__aggregate__");
  bundles.forEach((b) => validValues.add(b.id));

  if (!validValues.has(state.selectedServerId)) {
    state.selectedServerId = ov.default_server || (servers[0] ? servers[0].id : "default");
  }
  const prevVal = state.selectedServerId;
  switcher.textContent = "";
  if (showAggregated) {
    const opt = document.createElement("option");
    opt.value = "__aggregate__";
    opt.textContent = "/mcp (aggregated)";
    switcher.appendChild(opt);
  }
  if (servers.length === 0) {
    const opt = document.createElement("option");
    opt.value = "default";
    opt.textContent = "/mcp/default";
    switcher.appendChild(opt);
  } else {
    servers.forEach((srv) => {
      const opt = document.createElement("option");
      opt.value = srv.id;
      opt.textContent = `/mcp/${srv.id}${srv.is_default ? " (default)" : ""}`;
      switcher.appendChild(opt);
    });
  }
  bundles.forEach((b) => {
    const opt = document.createElement("option");
    opt.value = b.id;
    opt.textContent = `/mcp/${b.id} (bundle)`;
    switcher.appendChild(opt);
  });
  switcher.value = prevVal;

  // Pending OAuth badge on tab
  const pendingCount = (ov.oauth && ov.oauth.pending_count) || 0;
  const badge = $("tab-oauth-badge");
  badge.textContent = String(pendingCount);
  badge.classList.toggle("hidden", pendingCount === 0);
}

export function getSelectedServerHealth(ov) {
  const bridge = ov && ov.bridge;
  if (!bridge) return null;
  if (bridge.servers && bridge.servers[state.selectedServerId]) {
    return bridge.servers[state.selectedServerId];
  }
  if (bridge.servers && bridge.default_server && bridge.servers[bridge.default_server]) {
    return bridge.servers[bridge.default_server];
  }
  return bridge;
}

export function updateOuterOAuthArc(ov = state.overview) {
  if (!ov) return;
  const iso = ov.isolation || {};
  const oauth = ov.oauth || {};
  const outerArc = $("ring-outer-arc");
  const outerSub = $("svg-outer-sublabel");
  if (!outerArc || !outerSub) return;

  outerArc.setAttribute("stroke-dasharray", `${OUTER_CIRC.toFixed(2)} ${OUTER_CIRC.toFixed(2)}`);

  const pendingCount = oauth.pending_count || 0;
  if (!iso.proxy_reachable) {
    outerArc.setAttribute("stroke", "#DC2626");
    outerArc.setAttribute("stroke-dashoffset", (OUTER_CIRC * 0.88).toFixed(2));
    outerArc.classList.add("is-offline");
    outerSub.setAttribute("fill", "#DC2626");
    outerSub.textContent = `PROXY OFFLINE · ${pendingCount} PENDING (STORE)`;
    return;
  }

  outerArc.classList.remove("is-offline");
  if (pendingCount > 0) {
    outerArc.setAttribute("stroke", "#D4AF37");
    outerSub.setAttribute("fill", "#F2CA50");
    const earliestExp = oauth.earliest_pending_expires_at;
    if (typeof earliestExp === "number" && earliestExp > 0) {
      const ttl = Math.max(1, Number(oauth.pending_ttl_seconds) || 300);
      const remaining = Math.max(0, Math.ceil(earliestExp - Date.now() / 1000));
      const fraction = remaining === 0 ? 0 : Math.min(1, Math.max(0.03, remaining / ttl));
      const offset = OUTER_CIRC * (1 - fraction);
      outerArc.setAttribute("stroke-dashoffset", offset.toFixed(2));
      outerSub.textContent = remaining === 0
        ? `COVENANT ACTIVE · ${pendingCount} PENDING · EXPIRED`
        : `COVENANT ACTIVE · ${pendingCount} PENDING · ${remaining}s`;
    } else {
      outerArc.setAttribute("stroke-dashoffset", (OUTER_CIRC * 0.2).toFixed(2));
      outerSub.textContent = `COVENANT ACTIVE · ${pendingCount} PENDING`;
    }
  } else {
    outerArc.setAttribute("stroke", "#D4AF37");
    outerArc.setAttribute("stroke-dashoffset", (OUTER_CIRC * 0.5).toFixed(2));
    outerSub.setAttribute("fill", "#D4AF37");
    outerSub.textContent = `PROXY SEALED · ${oauth.tokens_count || 0} TOKENS`;
  }
}

export function startDialTimer() {
  stopDialTimer();
  state.dialTimer = setInterval(() => {
    if (state.overview && state.overview.oauth && (state.overview.oauth.pending_count || 0) > 0) {
      updateOuterOAuthArc(state.overview);
    }
  }, 1000);
}

export function stopDialTimer() {
  if (state.dialTimer) {
    clearInterval(state.dialTimer);
    state.dialTimer = null;
  }
}

function setWorkerRowHover(slot, hovered) {
  const tbody = $("workers-tbody");
  if (!tbody) return;
  const row = tbody.querySelector(`tr[data-slot="${slot}"]`);
  if (row) {
    row.classList.toggle("is-hovered", hovered);
  }
}

export function selectWorkerSlot(slot, { scrollIntoView = true } = {}) {
  state.selectedWorkerSlot = slot;

  const workersGroup = $("svg-worker-runes");
  if (workersGroup) {
    workersGroup.querySelectorAll(".worker-rune").forEach((g) => {
      g.classList.toggle("is-selected", Number(g.dataset.slot) === slot);
    });
  }

  if (state.activeTab !== "workers" && tabActivator) {
    tabActivator("workers");
  }

  const tbody = $("workers-tbody");
  if (tbody) {
    let targetRow = null;
    tbody.querySelectorAll("tr[data-slot]").forEach((tr) => {
      const isMatch = Number(tr.dataset.slot) === slot;
      tr.classList.toggle("is-selected", isMatch);
      if (isMatch) targetRow = tr;
    });
    if (targetRow && scrollIntoView) {
      const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      targetRow.scrollIntoView({ behavior: reduced ? "auto" : "smooth", block: "nearest" });
    }
  }
}

function createWorkerRuneElement(slot) {
  const g = document.createElementNS(SVG_NS, "g");
  g.setAttribute("class", "worker-rune");
  g.setAttribute("tabindex", "0");
  g.setAttribute("role", "button");
  g.dataset.slot = String(slot);

  const titleEl = document.createElementNS(SVG_NS, "title");
  g.appendChild(titleEl);

  const ring = document.createElementNS(SVG_NS, "circle");
  ring.setAttribute("class", "worker-rune-ring");
  ring.setAttribute("cx", "0");
  ring.setAttribute("cy", "0");
  ring.setAttribute("r", "14");
  ring.setAttribute("fill", "rgba(212, 175, 55, 0.12)");
  ring.setAttribute("stroke", "#F2CA50");
  ring.setAttribute("stroke-width", "1.2");
  ring.setAttribute("stroke-dasharray", "3 2");
  g.appendChild(ring);

  const poly = document.createElementNS(SVG_NS, "polygon");
  poly.setAttribute("class", "worker-rune-poly");
  g.appendChild(poly);

  const label = document.createElementNS(SVG_NS, "text");
  label.setAttribute("x", "0");
  label.setAttribute("text-anchor", "middle");
  label.setAttribute("class", "svg-rune-label");
  g.appendChild(label);

  const activate = () => {
    const slotNum = Number(g.dataset.slot);
    selectWorkerSlot(slotNum, { scrollIntoView: true });
    if (g.dataset.fault === "1") {
      jumpToFaultLogs(slotNum, g.dataset.pid ? Number(g.dataset.pid) : null);
    }
  };
  g.addEventListener("click", activate);
  g.addEventListener("keydown", (evt) => {
    if (evt.key === "Enter" || evt.key === " ") {
      evt.preventDefault();
      activate();
    }
  });
  g.addEventListener("mouseenter", () => setWorkerRowHover(Number(g.dataset.slot), true));
  g.addEventListener("mouseleave", () => setWorkerRowHover(Number(g.dataset.slot), false));
  g.addEventListener("focus", () => setWorkerRowHover(Number(g.dataset.slot), true));
  g.addEventListener("blur", () => setWorkerRowHover(Number(g.dataset.slot), false));

  return g;
}

export function renderAstrolabe(ov) {
  $("telemetry-epoch").textContent = `EPOCH ${ov.epoch || "—"}`;
  const iso = ov.isolation || {};
  const oauth = ov.oauth || {};
  const srvHealth = getSelectedServerHealth(ov);

  const proxyPort = (iso.proxy_bind || "127.0.0.1:8020").split(":").pop();
  const bridgeAddr = iso.bridge_bind || "127.0.0.1:8010";
  $("svg-outer-label").textContent = `${proxyPort} · OAUTH GATEWAY`;

  updateOuterOAuthArc(ov);

  // Highlight handshake nodes proportionally to clients/pending
  const nodes = $("svg-handshake-nodes").querySelectorAll("circle");
  const activeNodes = iso.proxy_reachable ? Math.min(8, Math.max(1, (oauth.clients_count || 0) + (oauth.pending_count || 0))) : 0;
  nodes.forEach((node, idx) => {
    if (!iso.proxy_reachable) {
      node.setAttribute("fill", "#2A0F12");
      node.setAttribute("stroke", "#DC2626");
      node.classList.remove("is-active");
      node.classList.add("is-offline");
    } else if (idx < activeNodes) {
      node.setAttribute("fill", "#D4AF37");
      node.setAttribute("stroke", "#F2CA50");
      node.classList.add("is-active");
      node.classList.remove("is-offline");
    } else {
      node.setAttribute("fill", "#12141A");
      node.setAttribute("stroke", "#4A4228");
      node.classList.remove("is-active", "is-offline");
    }
  });

  // Inner ring (Bridge)
  const innerRing = $("ring-inner-base");
  const innerGuide = $("ring-inner-guide");
  $("svg-core-addr").textContent = bridgeAddr;
  const coreState = $("svg-core-state");
  if (iso.bridge_reachable) {
    innerRing.setAttribute("stroke", "#D4AF37");
    innerRing.classList.remove("is-offline");
    if (innerGuide) innerGuide.classList.add("is-online");
    coreState.setAttribute("fill", "#D4AF37");
    coreState.textContent = "LOOPBACK SEALED";
  } else {
    innerRing.setAttribute("stroke", "#DC2626");
    innerRing.classList.add("is-offline");
    if (innerGuide) innerGuide.classList.remove("is-online");
    coreState.setAttribute("fill", "#DC2626");
    coreState.textContent = "ECLIPSE · OFFLINE";
  }

  // Dynamic 0..N-1 worker satellite runes via keyed SVG DOM reconciliation
  const workersGroup = $("svg-worker-runes");
  const existingRunes = new Map();
  Array.from(workersGroup.children).forEach((child) => {
    if (child.dataset && child.dataset.slot !== undefined) {
      existingRunes.set(child.dataset.slot, child);
    }
  });

  const workers = (srvHealth && Array.isArray(srvHealth.workers)) ? srvHealth.workers : [];
  const configuredSrv = (ov.servers || []).find((s) => s.id === state.selectedServerId);
  const poolSize = (srvHealth && srvHealth.pool_size) || workers.length || (configuredSrv ? configuredSrv.pool_size : 0);
  const count = Math.max(poolSize, workers.length);

  let busyCount = 0;
  const orbitRadius = 128;
  const activeSlotKeys = new Set();

  for (let i = 0; i < count; i++) {
    const w = workers[i] || { slot: i, alive: false, initialized: false, in_flight: 0 };
    const slotNum = w.slot !== undefined ? w.slot : i;
    const slotKey = String(slotNum);
    activeSlotKeys.add(slotKey);

    const isBusy = (w.in_flight || 0) > 0 || (w.active_streams || 0) > 0;
    const isFault = iso.bridge_reachable && w.pid && !w.alive;
    if (isBusy) busyCount += 1;

    const angle = -Math.PI / 2 + (2 * Math.PI * i) / Math.max(count, 1);
    const x = 200 + orbitRadius * Math.cos(angle);
    const y = 200 + orbitRadius * Math.sin(angle);

    let g = existingRunes.get(slotKey);
    if (!g) {
      g = createWorkerRuneElement(slotNum);
      workersGroup.appendChild(g);
    }

    g.setAttribute("transform", `translate(${x.toFixed(1)}, ${y.toFixed(1)})`);
    if (isBusy) {
      g.setAttribute("filter", "url(#brass-glow)");
    } else {
      g.removeAttribute("filter");
    }

    g.classList.toggle("is-busy", isBusy && iso.bridge_reachable && !isFault);
    g.classList.toggle("is-fault", Boolean(isFault || !iso.bridge_reachable));
    g.classList.toggle("is-selected", state.selectedWorkerSlot === slotNum);
    g.dataset.fault = isFault ? "1" : "0";
    g.dataset.pid = w.pid ? String(w.pid) : "";

    const poly = g.querySelector(".worker-rune-poly");
    const size = isBusy ? 10 : 8;
    poly.setAttribute("points", `0,-${size} ${size},0 0,${size} -${size},0`);
    if (isFault || !iso.bridge_reachable) {
      poly.setAttribute("fill", "#2A0F12");
      poly.setAttribute("stroke", "#DC2626");
      poly.setAttribute("stroke-width", "1.4");
    } else if (isBusy) {
      poly.setAttribute("fill", "#D4AF37");
      poly.setAttribute("stroke", "#F2CA50");
      poly.setAttribute("stroke-width", "1.5");
    } else if (w.alive && w.initialized) {
      poly.setAttribute("fill", "#12141A");
      poly.setAttribute("stroke", "#D4AF37");
      poly.setAttribute("stroke-width", "1.2");
    } else {
      poly.setAttribute("fill", "#12141A");
      poly.setAttribute("stroke", "#4A4228");
      poly.setAttribute("stroke-width", "1.1");
    }

    const label = g.querySelector(".svg-rune-label");
    label.setAttribute("y", y < 200 ? "-14" : "20");
    let statusLabel = "STANDBY";
    if (!iso.bridge_reachable) {
      statusLabel = "OFF";
      label.setAttribute("fill", "#DC2626");
    } else if (isFault) {
      statusLabel = "FAULT";
      label.setAttribute("fill", "#DC2626");
    } else if (isBusy) {
      statusLabel = "BUSY";
      label.setAttribute("fill", "#F2CA50");
    } else if (w.alive) {
      statusLabel = "IDLE";
      label.setAttribute("fill", "#F3F4F6");
    } else {
      statusLabel = "COLD";
      label.setAttribute("fill", "#9CA3AF");
    }
    const nextLabelText = `W${slotNum}·${statusLabel}`;
    if (label.textContent !== nextLabelText) {
      label.textContent = nextLabelText;
    }

    const pidText = w.pid ? `PID ${w.pid}` : "not spawned";
    const inFlight = w.in_flight || 0;
    const slotTag = `SLOT_${String(slotNum).padStart(2, "0")}`;
    const infoText = `${slotTag} · ${statusLabel} · ${pidText} · ${inFlight} in-flight`;
    g.setAttribute("aria-label", `Inspect ${infoText}`);
    const titleEl = g.querySelector("title");
    if (titleEl && titleEl.textContent !== infoText) {
      titleEl.textContent = infoText;
    }
  }

  // Remove stale runes no longer in the pool
  existingRunes.forEach((node, key) => {
    if (!activeSlotKeys.has(key)) {
      node.remove();
    }
  });

  // Bottom KPIs
  const activeSessions = (srvHealth && srvHealth.active_sessions) || 0;
  $("kpi-sessions").textContent = String(activeSessions).padStart(2, "0");
  $("kpi-capacity").textContent = `${busyCount} / ${count}`;
  const pollKpi = $("kpi-polling");
  pollKpi.textContent = state.pollingPaused ? "PAUSED" : "LIVE";
  pollKpi.classList.toggle("text-brass", !state.pollingPaused);
  pollKpi.classList.toggle("text-muted", state.pollingPaused);
}

export function renderWorkersAndSessions(ov) {
  const srvHealth = getSelectedServerHealth(ov);
  const workersTbody = $("workers-tbody");
  const sessionsTbody = $("sessions-tbody");

  const workers = (srvHealth && Array.isArray(srvHealth.workers)) ? srvHealth.workers : [];
  const poolSize = (srvHealth && srvHealth.pool_size) || workers.length;
  const routeLabel = state.selectedServerId === "__aggregate__"
    ? "/mcp (aggregated)"
    : `/mcp/${state.selectedServerId}`;
  $("workers-meta").textContent = `${routeLabel} · ${poolSize} slots`;

  workersTbody.textContent = "";
  if (!ov.isolation || !ov.isolation.bridge_reachable) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 9;
    td.className = "empty-cell bridge-unreachable-cell";

    const wrap = document.createElement("div");
    wrap.className = "bridge-unreachable-box";

    const head = document.createElement("div");
    head.className = "text-eclipse";
    const bridgeBind = (ov.isolation && ov.isolation.bridge_bind) || "127.0.0.1:8010";
    head.textContent = `Bridge unreachable at ${bridgeBind} (${ov.bridge_error || "connection refused"})`;

    const hint = document.createElement("div");
    hint.className = "bridge-unreachable-hint text-muted";
    hint.textContent = "Next steps: Start the local bridge (`python3 src/bridge.py`), check port 8010 parity, or run Readiness & Doctor.";

    const actions = document.createElement("div");
    actions.className = "action-row";
    const diagBtn = document.createElement("button");
    diagBtn.type = "button";
    diagBtn.className = "btn btn-brass-outline-sm mono";
    diagBtn.textContent = "Open Readiness & Doctor";
    diagBtn.addEventListener("click", () => {
      if (tabActivator) tabActivator("diagnostics");
    });
    actions.appendChild(diagBtn);

    wrap.appendChild(head);
    wrap.appendChild(hint);
    wrap.appendChild(actions);
    td.appendChild(wrap);
    tr.appendChild(td);
    workersTbody.appendChild(tr);
  } else if (workers.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 9;
    td.className = "empty-cell";
    td.textContent = "No worker slots spawned yet (lazy pool).";
    tr.appendChild(td);
    workersTbody.appendChild(tr);
  } else {
    workers.forEach((w) => {
      const tr = document.createElement("tr");
      const slotNum = w.slot !== undefined ? w.slot : 0;
      tr.dataset.slot = String(slotNum);
      if (state.selectedWorkerSlot === slotNum) {
        tr.classList.add("is-selected");
      }
      const isBusy = (w.in_flight || 0) > 0 || (w.active_streams || 0) > 0;
      const isFault = Boolean(!w.alive && w.pid);
      const stateText = isFault ? "FAULT" : (isBusy ? "BUSY" : (w.alive ? (w.initialized ? "IDLE" : "INIT") : "COLD"));
      const pillClass = isFault ? "state-pill is-error" : (isBusy ? "state-pill is-busy" : "state-pill");

      if (isFault) {
        tr.classList.add("is-fault-row");
        tr.setAttribute("tabindex", "0");
        tr.setAttribute("role", "button");
        tr.setAttribute("aria-label", `Inspect bridge error logs for faulted SLOT_${String(slotNum).padStart(2, "0")}`);
        tr.title = "Click or press Enter to filter Wire Log to Bridge · ERROR";
        const onJump = () => jumpToFaultLogs(slotNum, w.pid || null);
        tr.addEventListener("click", onJump);
        tr.addEventListener("keydown", (evt) => {
          if (evt.key === "Enter" || evt.key === " ") {
            evt.preventDefault();
            onJump();
          }
        });
      }

      const cells = [
        `SLOT_${String(slotNum).padStart(2, "0")}`,
        w.pid ? String(w.pid) : "—",
        null, // state pill
        String(w.in_flight || 0),
        String(w.active_streams || 0),
        w.last_rpc_age_s !== null && w.last_rpc_age_s !== undefined ? `${Number(w.last_rpc_age_s).toFixed(1)}s` : "—",
        String(w.total_requests || 0),
        String(w.restarts || 0),
        w.protocol_version || "—",
      ];
      cells.forEach((val, idx) => {
        const td = document.createElement("td");
        if (idx === 2) {
          const span = document.createElement("span");
          span.className = pillClass;
          span.textContent = isFault ? "FAULT · LOGS" : stateText;
          td.appendChild(span);
        } else {
          td.textContent = val;
        }
        tr.appendChild(td);
      });
      workersTbody.appendChild(tr);
    });
  }

  const sessions = (srvHealth && Array.isArray(srvHealth.sessions)) ? srvHealth.sessions : [];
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
  } else {
    sessions.forEach((s) => {
      const tr = document.createElement("tr");
      const vals = [
        s.session_id || s.id || "***",
        s.worker_id !== undefined ? `SLOT_${String(s.worker_id).padStart(2, "0")}` : "—",
        s.age_s !== undefined ? `${Number(s.age_s).toFixed(1)}s` : "—",
        s.idle_s !== undefined ? `${Number(s.idle_s).toFixed(1)}s` : "—",
        String(s.sse_queues !== undefined ? s.sse_queues : (s.active_streams || 0)),
      ];
      vals.forEach((v) => {
        const td = document.createElement("td");
        td.textContent = v;
        tr.appendChild(td);
      });
      sessionsTbody.appendChild(tr);
    });
  }
}
