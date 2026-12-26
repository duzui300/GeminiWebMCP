import { state, $, SVG_NS } from "./state.js";
import { apiFetch, updateTabBarOverflow, registerEscapeHandler, reconcileKeyedRows } from "./api.js";
import { updateTesterEndpointPreview, resetTesterServerState } from "./tester.js";
import { jumpToFaultLogs } from "./logs.js";

const OUTER_RING_RADIUS = 160;
const OUTER_CIRC = 2 * Math.PI * OUTER_RING_RADIUS;

let tabActivator = null;
let activePopoverRune = null;
let popoverEscapeRegistered = false;

export function setTabActivator(fn) {
  tabActivator = typeof fn === "function" ? fn : null;
}

export async function loadOverview() {
  const res = await apiFetch("/api/overview");
  if (!res.ok || !res.data) return res;
  state.overview = res.data;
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

  const prevSelected = state.selectedServerId;
  if (!validValues.has(state.selectedServerId)) {
    state.selectedServerId = ov.default_server || (servers[0] ? servers[0].id : "default");
    if (prevSelected !== state.selectedServerId) {
      state.selectedWorkerSlot = null;
      resetTesterServerState();
    }
  }
  const prevVal = state.selectedServerId;

  const desiredOpts = [];
  if (showAggregated) {
    desiredOpts.push({ value: "__aggregate__", text: "/mcp (aggregated)" });
  }
  if (servers.length === 0) {
    desiredOpts.push({ value: "default", text: "/mcp/default" });
  } else {
    servers.forEach((srv) => {
      desiredOpts.push({
        value: srv.id,
        text: `/mcp/${srv.id}${srv.is_default ? " (default)" : ""}`,
      });
    });
  }
  bundles.forEach((b) => {
    desiredOpts.push({ value: b.id, text: `/mcp/${b.id} (bundle)` });
  });

  const existingOpts = Array.from(switcher.options);
  const unchanged =
    existingOpts.length === desiredOpts.length &&
    desiredOpts.every((d, i) => existingOpts[i].value === d.value && existingOpts[i].textContent === d.text);
  if (!unchanged) {
    const existingByVal = new Map(existingOpts.map((o) => [o.value, o]));
    const desiredVals = new Set(desiredOpts.map((d) => d.value));
    existingOpts.forEach((o) => {
      if (!desiredVals.has(o.value)) o.remove();
    });
    desiredOpts.forEach((d, idx) => {
      let opt = existingByVal.get(d.value);
      if (!opt) {
        opt = document.createElement("option");
        opt.value = d.value;
      }
      if (opt.textContent !== d.text) {
        opt.textContent = d.text;
      }
      const refNode = switcher.options[idx] || null;
      if (opt !== refNode) {
        switcher.insertBefore(opt, refNode);
      }
    });
  }
  if (switcher.value !== prevVal) {
    switcher.value = prevVal;
  }

  // Pending OAuth badge on tab
  const pendingCount = (ov.oauth && ov.oauth.pending_count) || 0;
  const badge = $("tab-oauth-badge");
  badge.textContent = String(pendingCount);
  badge.classList.toggle("hidden", pendingCount === 0);
  window.requestAnimationFrame(updateTabBarOverflow);
}

function synthesizeCombinedHealth(bridgeServers, memberIds) {
  const workers = [];
  const sessions = [];
  let poolSize = 0;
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
  });
  return {
    combined: true,
    pool_size: poolSize,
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
    outerSub.setAttribute("fill", "#F87171");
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

function setWorkerRowHover(workerKey, hovered) {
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
  state.selectedWorkerSlot = keyStr;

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

function ensureAstrolabeTicks() {
  const ticksGroup = $("svg-degree-ticks");
  if (!ticksGroup || ticksGroup.dataset.initialized === "1") return;
  ticksGroup.dataset.initialized = "1";

  const cx = 200;
  const cy = 200;
  const outerR = 177;

  for (let deg = 0; deg < 360; deg += 5) {
    const rad = ((deg - 90) * Math.PI) / 180;
    const isCardinal = deg % 90 === 0;
    const isMajor = deg % 30 === 0;
    const innerR = isCardinal ? 168 : (isMajor ? 171 : 174);

    const x1 = cx + innerR * Math.cos(rad);
    const y1 = cy + innerR * Math.sin(rad);
    const x2 = cx + outerR * Math.cos(rad);
    const y2 = cy + outerR * Math.sin(rad);

    const line = document.createElementNS(SVG_NS, "line");
    line.setAttribute("x1", x1.toFixed(1));
    line.setAttribute("y1", y1.toFixed(1));
    line.setAttribute("x2", x2.toFixed(1));
    line.setAttribute("y2", y2.toFixed(1));
    line.setAttribute("stroke", isCardinal ? "#D4AF37" : (isMajor ? "#4A4228" : "#272A34"));
    line.setAttribute("stroke-width", isCardinal ? "1.25" : (isMajor ? "0.9" : "0.65"));
    if (!isCardinal && !isMajor) {
      line.setAttribute("opacity", "0.75");
    }
    ticksGroup.appendChild(line);
  }

  // Subtle ordinal degree markings (45/135/225/315) tucked clear of top/bottom labels
  [
    [45, "045°"],
    [135, "135°"],
    [225, "225°"],
    [315, "315°"],
  ].forEach(([deg, text]) => {
    const rad = ((deg - 90) * Math.PI) / 180;
    const r = 189;
    const tx = cx + r * Math.cos(rad);
    const ty = cy + r * Math.sin(rad) + 3;
    const el = document.createElementNS(SVG_NS, "text");
    el.setAttribute("x", tx.toFixed(1));
    el.setAttribute("y", ty.toFixed(1));
    el.setAttribute("text-anchor", "middle");
    el.setAttribute("fill", "#4A4228");
    el.setAttribute("class", "svg-degree-mark");
    el.textContent = text;
    ticksGroup.appendChild(el);
  });
}

function ensurePopoverEscapeHandler() {
  if (popoverEscapeRegistered) return;
  popoverEscapeRegistered = true;
  registerEscapeHandler("rune-popover", 80, () => {
    const pop = $("astrolabe-rune-popover");
    if (pop && !pop.classList.contains("hidden")) {
      hideRunePopover();
      return true;
    }
    return false;
  });
}

function updateRunePopoverContent(g) {
  const pop = $("astrolabe-rune-popover");
  if (!pop || !g) return;
  const slotEl = $("rune-popover-slot");
  const statusEl = $("rune-popover-status");
  const pidEl = $("rune-popover-pid");
  const infEl = $("rune-popover-inflight");
  const strEl = $("rune-popover-streams");

  if (slotEl) slotEl.textContent = g.dataset.slotTag || `SLOT_${String(g.dataset.slot || "0").padStart(2, "0")}`;
  if (statusEl) {
    statusEl.textContent = g.dataset.statusLabel || "IDLE";
    statusEl.className = "state-pill" + (g.dataset.statusClass ? ` ${g.dataset.statusClass}` : "");
  }
  if (pidEl) pidEl.textContent = g.dataset.pid || "—";
  if (infEl) infEl.textContent = g.dataset.inFlight || "0";
  if (strEl) strEl.textContent = g.dataset.activeStreams || "0";

  pop.classList.remove("quad-tl", "quad-tr", "quad-bl", "quad-br");
  pop.classList.add(g.dataset.quadrant || "quad-tr");
}

function showRunePopover(g) {
  ensurePopoverEscapeHandler();
  const pop = $("astrolabe-rune-popover");
  if (!pop || !g) return;
  if (activePopoverRune && activePopoverRune !== g) {
    activePopoverRune.removeAttribute("aria-describedby");
  }
  activePopoverRune = g;
  updateRunePopoverContent(g);
  g.setAttribute("aria-describedby", "astrolabe-rune-popover");
  pop.classList.remove("hidden");
}

export function hideRunePopover() {
  const pop = $("astrolabe-rune-popover");
  if (pop) pop.classList.add("hidden");
  if (activePopoverRune) {
    activePopoverRune.removeAttribute("aria-describedby");
    activePopoverRune = null;
  }
}

function createWorkerRuneElement(workerKey, slot) {
  const g = document.createElementNS(SVG_NS, "g");
  g.setAttribute("class", "worker-rune");
  g.setAttribute("tabindex", "0");
  g.setAttribute("role", "button");
  g.dataset.workerKey = String(workerKey);
  g.dataset.slot = String(slot);

  const filament = document.createElementNS(SVG_NS, "line");
  filament.setAttribute("class", "worker-rune-filament");
  filament.setAttribute("stroke", "#4A4228");
  filament.setAttribute("stroke-width", "1");
  filament.setAttribute("stroke-dasharray", "2 2");
  g.appendChild(filament);

  const ring = document.createElementNS(SVG_NS, "circle");
  ring.setAttribute("class", "worker-rune-ring");
  ring.setAttribute("cx", "0");
  ring.setAttribute("cy", "0");
  ring.setAttribute("r", "15");
  ring.setAttribute("fill", "rgba(212, 175, 55, 0.12)");
  ring.setAttribute("stroke", "#F2CA50");
  ring.setAttribute("stroke-width", "1.1");
  ring.setAttribute("stroke-dasharray", "3 2");
  g.appendChild(ring);

  const socket = document.createElementNS(SVG_NS, "circle");
  socket.setAttribute("class", "worker-rune-socket");
  socket.setAttribute("cx", "0");
  socket.setAttribute("cy", "0");
  socket.setAttribute("r", "11");
  socket.setAttribute("fill", "#0C0D12");
  socket.setAttribute("stroke", "#272A34");
  socket.setAttribute("stroke-width", "1");
  g.appendChild(socket);

  const poly = document.createElementNS(SVG_NS, "polygon");
  poly.setAttribute("class", "worker-rune-poly");
  g.appendChild(poly);

  const corePip = document.createElementNS(SVG_NS, "circle");
  corePip.setAttribute("class", "worker-rune-core");
  corePip.setAttribute("cx", "0");
  corePip.setAttribute("cy", "0");
  corePip.setAttribute("r", "1.8");
  corePip.setAttribute("fill", "#4A4228");
  g.appendChild(corePip);

  const label = document.createElementNS(SVG_NS, "text");
  label.setAttribute("x", "0");
  label.setAttribute("text-anchor", "middle");
  label.setAttribute("class", "svg-rune-label");
  g.appendChild(label);

  const activate = () => {
    const keyStr = g.dataset.workerKey || g.dataset.slot;
    const slotNum = Number(g.dataset.slot);
    selectWorkerSlot(keyStr, { scrollIntoView: true });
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
  g.addEventListener("mouseenter", () => {
    setWorkerRowHover(g.dataset.workerKey || g.dataset.slot, true);
    showRunePopover(g);
  });
  g.addEventListener("mouseleave", () => {
    setWorkerRowHover(g.dataset.workerKey || g.dataset.slot, false);
    if (document.activeElement !== g) {
      hideRunePopover();
    }
  });
  g.addEventListener("focus", () => {
    setWorkerRowHover(g.dataset.workerKey || g.dataset.slot, true);
    showRunePopover(g);
  });
  g.addEventListener("blur", () => {
    setWorkerRowHover(g.dataset.workerKey || g.dataset.slot, false);
    if (activePopoverRune === g) {
      hideRunePopover();
    }
  });
  g.addEventListener("touchstart", () => {
    showRunePopover(g);
  }, { passive: true });

  return g;
}

export function renderAstrolabe(ov) {
  ensureAstrolabeTicks();
  $("telemetry-epoch").textContent = `EPOCH ${ov.epoch || "—"}`;
  const iso = ov.isolation || {};
  const oauth = ov.oauth || {};
  const srvHealth = getSelectedServerHealth(ov);

  const proxyPort = (iso.proxy_bind || "127.0.0.1:8020").split(":").pop();
  const bridgeAddr = iso.bridge_bind || "127.0.0.1:8010";
  $("svg-outer-label").textContent = `${proxyPort} · OAUTH GATEWAY`;

  updateOuterOAuthArc(ov);

  // Outer celestial filigree ring tracks proxy reachability
  const outerFiligree = $("ring-outer-filigree");
  if (outerFiligree) {
    outerFiligree.classList.toggle("is-online", Boolean(iso.proxy_reachable));
  }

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
  const sacredReticle = $("ring-sacred-reticle");
  const corePulse = $("ring-core-pulse");
  $("svg-core-addr").textContent = bridgeAddr;
  const coreState = $("svg-core-state");
  if (iso.bridge_reachable) {
    innerRing.setAttribute("stroke", "url(#brass-bevel)");
    innerRing.classList.remove("is-offline");
    if (innerGuide) innerGuide.classList.add("is-online");
    if (sacredReticle) sacredReticle.classList.add("is-online");
    if (corePulse) {
      corePulse.setAttribute("stroke", "#4A4228");
      corePulse.classList.add("is-online");
      corePulse.classList.remove("is-offline");
    }
    coreState.setAttribute("fill", "#D4AF37");
    coreState.textContent = "LOOPBACK SEALED";
  } else {
    innerRing.setAttribute("stroke", "url(#eclipse-bevel)");
    innerRing.classList.add("is-offline");
    if (innerGuide) innerGuide.classList.remove("is-online");
    if (sacredReticle) sacredReticle.classList.remove("is-online");
    if (corePulse) {
      corePulse.setAttribute("stroke", "#DC2626");
      corePulse.classList.remove("is-online");
      corePulse.classList.add("is-offline");
    }
    coreState.setAttribute("fill", "#F87171");
    coreState.textContent = "ECLIPSE · OFFLINE";
  }

  // Dynamic 0..N-1 worker satellite runes via keyed SVG DOM reconciliation
  const workersGroup = $("svg-worker-runes");
  const existingRunes = new Map();
  Array.from(workersGroup.children).forEach((child) => {
    if (child.dataset && child.dataset.workerKey !== undefined) {
      existingRunes.set(child.dataset.workerKey, child);
    } else if (child.dataset && child.dataset.slot !== undefined) {
      existingRunes.set(child.dataset.slot, child);
    }
  });

  const isCombined = Boolean(srvHealth && srvHealth.combined);
  const workers = (srvHealth && Array.isArray(srvHealth.workers)) ? srvHealth.workers : [];
  const configuredSrv = (ov.servers || []).find((s) => s.id === state.selectedServerId);
  const poolSize = (srvHealth && srvHealth.pool_size) || workers.length || (configuredSrv ? configuredSrv.pool_size : 0);
  const count = isCombined ? workers.length : Math.max(poolSize, workers.length);

  // 3 Density Tiers: Standard (1-8), Compact (9-16), Dual-Orbit (17-64)
  const isDense = count >= 17;
  const isCompact = count >= 9 && count <= 16;
  const innerRingRadius = 96;
  const socketRadius = isDense ? 7 : (isCompact ? 9 : 11);
  const ringRadius = isDense ? 10 : (isCompact ? 12 : 15);

  let busyCount = 0;
  const activeSlotKeys = new Set();

  for (let i = 0; i < count; i++) {
    const w = workers[i] || { slot: i, alive: false, initialized: false, in_flight: 0 };
    const slotNum = w.slot !== undefined ? w.slot : i;
    const slotKey = w._worker_key || `${w._server_id || state.selectedServerId}:${slotNum}`;
    activeSlotKeys.add(slotKey);

    const isBusy = (w.in_flight || 0) > 0 || (w.active_streams || 0) > 0;
    const isFault = iso.bridge_reachable && w.pid && !w.alive;
    if (isBusy) busyCount += 1;

    const orbitRadius = isDense ? (i % 2 === 0 ? 114 : 138) : 126;
    const angle = -Math.PI / 2 + (2 * Math.PI * i) / Math.max(count, 1);
    const cosA = Math.cos(angle);
    const sinA = Math.sin(angle);
    const x = 200 + orbitRadius * cosA;
    const y = 200 + orbitRadius * sinA;

    let g = existingRunes.get(slotKey);
    if (!g) {
      g = createWorkerRuneElement(slotKey, slotNum);
      workersGroup.appendChild(g);
    }

    g.setAttribute("transform", `translate(${x.toFixed(1)}, ${y.toFixed(1)})`);
    if (isBusy && iso.bridge_reachable && !isFault) {
      g.setAttribute("filter", "url(#brass-glow)");
    } else {
      g.removeAttribute("filter");
    }

    g.classList.toggle("is-busy", isBusy && iso.bridge_reachable && !isFault);
    g.classList.toggle("is-fault", Boolean(isFault || !iso.bridge_reachable));
    g.classList.toggle("is-selected", state.selectedWorkerSlot === slotKey);
    g.classList.toggle("is-compact", isCompact);
    g.classList.toggle("is-dense", isDense);
    g.dataset.workerKey = slotKey;
    g.dataset.slot = String(slotNum);
    g.dataset.fault = isFault ? "1" : "0";
    g.dataset.pid = w.pid ? String(w.pid) : "";

    // Radial connection filament from socket rim inward to inner bridge ring (r=96)
    const filament = g.querySelector(".worker-rune-filament");
    if (filament) {
      const radialSpan = orbitRadius - innerRingRadius;
      filament.setAttribute("x1", (-socketRadius * cosA).toFixed(1));
      filament.setAttribute("y1", (-socketRadius * sinA).toFixed(1));
      filament.setAttribute("x2", (-radialSpan * cosA).toFixed(1));
      filament.setAttribute("y2", (-radialSpan * sinA).toFixed(1));
      if (isFault || !iso.bridge_reachable) {
        filament.setAttribute("stroke", "#DC2626");
        filament.setAttribute("stroke-dasharray", "2 2");
        filament.setAttribute("opacity", "0.75");
      } else if (isBusy) {
        filament.setAttribute("stroke", "#D4AF37");
        filament.removeAttribute("stroke-dasharray");
        filament.setAttribute("opacity", "0.95");
      } else if (w.alive && w.initialized) {
        filament.setAttribute("stroke", "#4A4228");
        filament.setAttribute("stroke-dasharray", "3 2");
        filament.setAttribute("opacity", "0.85");
      } else {
        filament.setAttribute("stroke", "#272A34");
        filament.setAttribute("stroke-dasharray", "2 3");
        filament.setAttribute("opacity", "0.65");
      }
    }

    const ring = g.querySelector(".worker-rune-ring");
    if (ring) ring.setAttribute("r", String(ringRadius));
    const socket = g.querySelector(".worker-rune-socket");
    if (socket) socket.setAttribute("r", String(socketRadius));
    const corePip = g.querySelector(".worker-rune-core");
    const poly = g.querySelector(".worker-rune-poly");
    const size = isDense ? (isBusy ? 5.2 : 4.2) : (isCompact ? (isBusy ? 6.6 : 5.4) : (isBusy ? 8.2 : 6.8));
    poly.setAttribute("points", `0,-${size} ${size},0 0,${size} -${size},0`);

    if (isFault || !iso.bridge_reachable) {
      if (socket) socket.setAttribute("stroke", "#DC2626");
      poly.setAttribute("fill", "#2A0F12");
      poly.setAttribute("stroke", "#DC2626");
      poly.setAttribute("stroke-width", "1.35");
      if (corePip) corePip.setAttribute("fill", "#EF4444");
    } else if (isBusy) {
      if (socket) socket.setAttribute("stroke", "#D4AF37");
      poly.setAttribute("fill", "url(#brass-bevel)");
      poly.setAttribute("stroke", "#F2CA50");
      poly.setAttribute("stroke-width", "1.35");
      if (corePip) corePip.setAttribute("fill", "#0A0B0E");
    } else if (w.alive && w.initialized) {
      if (socket) socket.setAttribute("stroke", "#4A4228");
      poly.setAttribute("fill", "#12141A");
      poly.setAttribute("stroke", "#D4AF37");
      poly.setAttribute("stroke-width", "1.15");
      if (corePip) corePip.setAttribute("fill", "#D4AF37");
    } else {
      if (socket) socket.setAttribute("stroke", "#272A34");
      poly.setAttribute("fill", "#12141A");
      poly.setAttribute("stroke", "#4A4228");
      poly.setAttribute("stroke-width", "1.05");
      if (corePip) corePip.setAttribute("fill", "#4A4228");
    }

    const label = g.querySelector(".svg-rune-label");
    if (isDense) {
      const inward = socketRadius + 5.5;
      label.setAttribute("x", (-inward * cosA).toFixed(1));
      label.setAttribute("y", (-inward * sinA + 2.2).toFixed(1));
    } else if (isCompact) {
      const inward = socketRadius + 7;
      label.setAttribute("x", (-inward * cosA).toFixed(1));
      label.setAttribute("y", (-inward * sinA + 2.5).toFixed(1));
    } else {
      label.setAttribute("x", "0");
      label.setAttribute("y", sinA > 0.25 ? String(-(socketRadius + 5)) : String(socketRadius + 9));
    }

    let statusLabel = "STANDBY";
    let statusClass = "";
    if (!iso.bridge_reachable) {
      statusLabel = "OFF";
      statusClass = "is-error";
      label.setAttribute("fill", "#F87171");
    } else if (isFault) {
      statusLabel = "FAULT";
      statusClass = "is-error";
      label.setAttribute("fill", "#F87171");
    } else if (isBusy) {
      statusLabel = "BUSY";
      statusClass = "is-busy";
      label.setAttribute("fill", "#F2CA50");
    } else if (w.alive) {
      statusLabel = "IDLE";
      label.setAttribute("fill", "#F3F4F6");
    } else {
      statusLabel = "COLD";
      label.setAttribute("fill", "#9CA3AF");
    }
    const nextLabelText = isCombined && w._server_id
      ? ((isCompact || isDense) ? `${w._server_id.slice(0, 3)}:${slotNum}` : `${w._server_id.slice(0, 4)}:${slotNum}·${statusLabel}`)
      : ((isCompact || isDense) ? `W${slotNum}` : `W${slotNum}·${statusLabel}`);
    if (label.textContent !== nextLabelText) {
      label.textContent = nextLabelText;
    }

    const pidText = w.pid ? `PID ${w.pid}` : "not spawned";
    const inFlight = w.in_flight || 0;
    const activeStreams = w.active_streams || 0;
    const slotTag = isCombined && w._server_id
      ? `${w._server_id} · SLOT_${String(slotNum).padStart(2, "0")}`
      : `SLOT_${String(slotNum).padStart(2, "0")}`;
    const infoText = `${slotTag} · ${statusLabel} · ${pidText} · ${inFlight} in-flight`;
    g.setAttribute("aria-label", `Inspect ${infoText}`);
    g.dataset.slotTag = slotTag;
    g.dataset.statusLabel = statusLabel;
    g.dataset.statusClass = statusClass;
    g.dataset.inFlight = String(inFlight);
    g.dataset.activeStreams = String(activeStreams);
    // Position popover in the opposite vertical half so it does not cover the active rune
    g.dataset.quadrant = y < 200
      ? (x < 200 ? "quad-br" : "quad-bl")
      : (x < 200 ? "quad-tr" : "quad-tl");
    if (activePopoverRune === g) {
      updateRunePopoverContent(g);
    }
  }

  // Remove stale runes no longer in the pool
  existingRunes.forEach((node, key) => {
    if (!activeSlotKeys.has(key)) {
      if (activePopoverRune === node) {
        hideRunePopover();
      }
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

  renderCelestialAlmanac(ov);
}

export function computeLunarPhase(epochSeconds) {
  const KNOWN_NEW_MOON_EPOCH = 947182440; // 2000-01-06T18:14:00Z
  const SYNODIC_MONTH_SEC = 2551442.861; // 29.53058867 days
  const ts = typeof epochSeconds === "number" && epochSeconds > 0
    ? epochSeconds
    : Math.floor(Date.now() / 1000);
  const raw = (((ts - KNOWN_NEW_MOON_EPOCH) % SYNODIC_MONTH_SEC) + SYNODIC_MONTH_SEC) % SYNODIC_MONTH_SEC;
  const phase = raw / SYNODIC_MONTH_SEC; // 0 = new, 0.5 = full
  const illumination = 0.5 * (1 - Math.cos(2 * Math.PI * phase));
  const illumPct = Math.round(illumination * 100);

  let name = "NEW MOON";
  if (phase < 0.03 || phase >= 0.97) name = "NEW MOON";
  else if (phase < 0.22) name = "WAXING CRESCENT";
  else if (phase < 0.28) name = "FIRST QUARTER";
  else if (phase < 0.47) name = "WAXING GIBBOUS";
  else if (phase < 0.53) name = "FULL MOON";
  else if (phase < 0.72) name = "WANING GIBBOUS";
  else if (phase < 0.78) name = "LAST QUARTER";
  else name = "WANING CRESCENT";

  // Pure SVG lit-disc path centered at (18, 18), r=12 (zero inline styles)
  const r = 12;
  let pathD = "";
  if (illumination >= 0.98) {
    pathD = "M 18 6 A 12 12 0 1 1 18 30 A 12 12 0 1 1 18 6 Z";
  } else if (illumination > 0.02) {
    const rx = Math.max(0.4, Math.abs(Math.cos(2 * Math.PI * phase)) * r).toFixed(2);
    if (phase < 0.5) {
      const termSweep = phase < 0.25 ? 0 : 1;
      pathD = `M 18 6 A 12 12 0 0 1 18 30 A ${rx} 12 0 0 ${termSweep} 18 6 Z`;
    } else {
      const termSweep = phase < 0.75 ? 0 : 1;
      pathD = `M 18 6 A 12 12 0 0 0 18 30 A ${rx} 12 0 0 ${termSweep} 18 6 Z`;
    }
  }

  return { phase, illumPct, name, pathD };
}

export function renderCelestialAlmanac(ov) {
  if (!ov || !$("almanac-panel")) return;
  const iso = ov.isolation || {};
  const oauth = ov.oauth || {};
  const epochSec = typeof ov.epoch === "number" && ov.epoch > 0
    ? ov.epoch
    : Math.floor(Date.now() / 1000);

  // 1. Live Lunar Phase Medallion & UTC Stamp
  const lunar = computeLunarPhase(epochSec);
  const litEl = $("almanac-lunar-lit");
  if (litEl) {
    litEl.setAttribute("d", lunar.pathD);
    litEl.setAttribute("fill", lunar.illumPct > 2 ? "#D4AF37" : "none");
  }
  const phaseLabel = $("almanac-phase-label");
  if (phaseLabel) {
    phaseLabel.textContent = `${lunar.name} · ${lunar.illumPct}%`;
  }
  const siderealBadge = $("almanac-sidereal-badge");
  if (siderealBadge) {
    const dt = new Date(epochSec * 1000);
    const hh = String(dt.getUTCHours()).padStart(2, "0");
    const mm = String(dt.getUTCMinutes()).padStart(2, "0");
    siderealBadge.textContent = `UTC ${hh}:${mm}`;
  }

  // 2. Row 1: Active Route & Isolation Sigil
  const routeVal = $("almanac-route-value");
  const isoBadge = $("almanac-isolation-badge");
  const routeSigil = $("almanac-route-sigil");
  const isAgg = state.selectedServerId === "__aggregate__";
  const matchedBundle = (ov.bundles || []).find((b) => b.id === state.selectedServerId);
  const configuredSrv = (ov.servers || []).find((s) => s.id === state.selectedServerId);
  const fullSrv = state.serversData && Array.isArray(state.serversData.servers)
    ? state.serversData.servers.find((s) => s.id === state.selectedServerId)
    : null;

  if (routeVal) {
    routeVal.textContent = isAgg ? "/mcp (agg)" : `/mcp/${state.selectedServerId}`;
  }
  let modeLabel = "SHARED";
  if (isAgg) {
    modeLabel = "AGGREGATED";
  } else if (matchedBundle) {
    modeLabel = "BUNDLE";
  } else {
    const rawIso = (configuredSrv && configuredSrv.session_isolation)
      || (fullSrv && (fullSrv.session_isolation || fullSrv.isolation))
      || "shared";
    modeLabel = String(rawIso).toUpperCase();
  }
  if (isoBadge) {
    isoBadge.textContent = modeLabel;
    isoBadge.classList.toggle("is-brass", Boolean(iso.bridge_reachable));
    isoBadge.classList.toggle("is-eclipse", !iso.bridge_reachable);
  }
  if (routeSigil) {
    routeSigil.classList.toggle("is-brass", Boolean(iso.bridge_reachable));
    routeSigil.classList.toggle("is-eclipse", !iso.bridge_reachable);
  }

  // 3. Row 2: OAuth Covenant Posture & Pure SVG Meter Bar
  const clients = Number(oauth.clients_count || 0);
  const tokens = Number(oauth.tokens_count || 0);
  const pending = Number(oauth.pending_count || 0);
  const oauthSummary = $("almanac-oauth-summary");
  if (oauthSummary) {
    oauthSummary.textContent = `${clients} CLIENTS · ${tokens} TOKENS · ${pending} PENDING`;
  }
  const covenantSigil = $("almanac-covenant-sigil");
  if (covenantSigil) {
    covenantSigil.classList.toggle("is-brass", Boolean(iso.proxy_reachable));
    covenantSigil.classList.toggle("is-eclipse", !iso.proxy_reachable);
  }
  const meterFill = $("almanac-meter-fill");
  if (meterFill) {
    const maxMeterW = 219;
    if (!iso.proxy_reachable) {
      meterFill.setAttribute("width", String(maxMeterW));
      meterFill.setAttribute("fill", "#DC2626");
    } else {
      const activityScore = clients * 18 + tokens * 22 + pending * 40;
      const fillW = Math.min(maxMeterW, Math.max(18, activityScore));
      meterFill.setAttribute("width", String(fillW));
      meterFill.setAttribute("fill", pending > 0 ? "#F2CA50" : "#D4AF37");
    }
  }

  // 4. Row 3: Loopback Seal & Gateway Conduit
  const proxyPort = (iso.proxy_bind || "127.0.0.1:8020").split(":").pop();
  const bridgePort = (iso.bridge_bind || "127.0.0.1:8010").split(":").pop();
  const conduitPorts = $("almanac-conduit-ports");
  if (conduitPorts) {
    conduitPorts.textContent = `${proxyPort} → ${bridgePort}`;
  }
  const bothOk = Boolean(iso.proxy_reachable && iso.bridge_reachable);
  const bothDown = Boolean(!iso.proxy_reachable && !iso.bridge_reachable);
  const conduitState = $("almanac-conduit-state");
  if (conduitState) {
    conduitState.textContent = bothOk ? "SEALED" : (bothDown ? "ECLIPSE" : "DEGRADED");
    conduitState.classList.toggle("is-brass", bothOk);
    conduitState.classList.toggle("is-eclipse", !bothOk);
  }
  const conduitSigil = $("almanac-conduit-sigil");
  if (conduitSigil) {
    conduitSigil.classList.toggle("is-brass", bothOk);
    conduitSigil.classList.toggle("is-eclipse", !bothOk);
  }
}

export function renderWorkersAndSessions(ov) {
  const srvHealth = getSelectedServerHealth(ov);
  const workersTbody = $("workers-tbody");
  const sessionsTbody = $("sessions-tbody");

  const isCombined = Boolean(srvHealth && srvHealth.combined);
  const workers = (srvHealth && Array.isArray(srvHealth.workers)) ? srvHealth.workers : [];
  const poolSize = (srvHealth && srvHealth.pool_size) || workers.length;
  const routeLabel = state.selectedServerId === "__aggregate__"
    ? "/mcp (aggregated)"
    : `/mcp/${state.selectedServerId}`;
  $("workers-meta").textContent = `${routeLabel} · ${poolSize} slots`;

  let workerItems;
  if (!ov.isolation || !ov.isolation.bridge_reachable) {
    const bridgeBind = (ov.isolation && ov.isolation.bridge_bind) || "127.0.0.1:8010";
    workerItems = [{
      _placeholder: "unreachable",
      headText: `Bridge unreachable at ${bridgeBind} (${ov.bridge_error || "connection refused"})`,
    }];
  } else if (workers.length === 0) {
    workerItems = [{ _placeholder: "empty" }];
  } else {
    workerItems = workers;
  }

  reconcileKeyedRows(workersTbody, workerItems, {
    getKey: (w, idx) => {
      if (w._placeholder) return `__placeholder__:${w._placeholder}`;
      const slotNum = w.slot !== undefined ? w.slot : idx;
      return w._worker_key || `${w._server_id || state.selectedServerId}:${slotNum}`;
    },
    createRow: (w, idx) => {
      const tr = document.createElement("tr");
      if (w._placeholder === "unreachable") {
        tr.dataset.emptyState = "unreachable";
        const td = document.createElement("td");
        td.colSpan = 9;
        td.className = "empty-cell bridge-unreachable-cell";

        const wrap = document.createElement("div");
        wrap.className = "bridge-unreachable-box";

        const head = document.createElement("div");
        head.className = "text-eclipse bridge-unreachable-head";
        head.textContent = w.headText;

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
        return tr;
      }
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
      const workerKey = w._worker_key || `${w._server_id || state.selectedServerId}:${slotNum}`;
      tr.dataset.workerKey = workerKey;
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
        if (tr.dataset.fault === "1") {
          const sNum = Number(tr.dataset.slot);
          const pVal = tr.dataset.pid ? Number(tr.dataset.pid) : null;
          jumpToFaultLogs(sNum, pVal);
        }
      };
      tr.addEventListener("click", onJump);
      tr.addEventListener("keydown", (evt) => {
        if (tr.dataset.fault === "1" && (evt.key === "Enter" || evt.key === " ")) {
          evt.preventDefault();
          onJump();
        }
      });
      return tr;
    },
    updateRow: (tr, w, idx) => {
      if (w._placeholder === "unreachable") {
        const headEl = tr.querySelector(".bridge-unreachable-head");
        if (headEl && headEl.textContent !== w.headText) {
          headEl.textContent = w.headText;
        }
        return;
      }
      if (w._placeholder) return;

      const slotNum = w.slot !== undefined ? w.slot : idx;
      const workerKey = w._worker_key || `${w._server_id || state.selectedServerId}:${slotNum}`;
      tr.dataset.workerKey = workerKey;
      tr.dataset.slot = String(slotNum);
      tr.dataset.pid = w.pid ? String(w.pid) : "";
      tr.classList.toggle("is-selected", state.selectedWorkerSlot === workerKey);

      const isBusy = (w.in_flight || 0) > 0 || (w.active_streams || 0) > 0;
      const isFault = Boolean(!w.alive && w.pid);
      const stateText = isFault ? "FAULT" : (isBusy ? "BUSY" : (w.alive ? (w.initialized ? "IDLE" : "INIT") : "COLD"));
      const pillClass = isFault ? "state-pill is-error" : (isBusy ? "state-pill is-busy" : "state-pill");
      const slotDisplay = isCombined && w._server_id
        ? `${w._server_id} · SLOT_${String(slotNum).padStart(2, "0")}`
        : `SLOT_${String(slotNum).padStart(2, "0")}`;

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

      const cells = [
        slotDisplay,
        w.pid ? String(w.pid) : "—",
        isFault ? "FAULT · LOGS" : stateText,
        String(w.in_flight || 0),
        String(w.active_streams || 0),
        w.last_rpc_age_s !== null && w.last_rpc_age_s !== undefined ? `${Number(w.last_rpc_age_s).toFixed(1)}s` : "—",
        String(w.total_requests || 0),
        String(w.restarts || 0),
        w.protocol_version || "—",
      ];
      cells.forEach((val, cellIdx) => {
        const td = tr.children[cellIdx];
        if (!td) return;
        if (cellIdx === 2) {
          const span = td.firstElementChild;
          if (span) {
            if (span.className !== pillClass) span.className = pillClass;
            if (span.textContent !== val) span.textContent = val;
          }
        } else if (td.textContent !== val) {
          td.textContent = val;
        }
      });
    },
  });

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
      const slotLabel = s.worker_id !== undefined
        ? (isCombined && s._server_id
          ? `${s._server_id} · SLOT_${String(s.worker_id).padStart(2, "0")}`
          : `SLOT_${String(s.worker_id).padStart(2, "0")}`)
        : (isCombined && s._server_id ? s._server_id : "—");
      const vals = [
        s.session_id || s.id || "***",
        slotLabel,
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
