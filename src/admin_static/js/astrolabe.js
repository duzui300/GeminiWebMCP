import { state, $, SVG_NS, setState } from "./state.js";
import { registerEscapeHandler } from "./api.js";
import { renderCelestialAlmanac } from "./almanac.js";
import { getSelectedServerHealth, selectWorkerSlot, setWorkerRowHover } from "./overview.js";
import { jumpToFaultLogs } from "./logs.js";

const OUTER_RING_RADIUS = 160;
const OUTER_CIRC = 2 * Math.PI * OUTER_RING_RADIUS;

let activePopoverRune = null;
let popoverEscapeRegistered = false;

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

  if (oauth.proxy_auth_error) {
    outerArc.setAttribute("stroke", "#DC2626");
    outerArc.setAttribute("stroke-dashoffset", (OUTER_CIRC * 0.88).toFixed(2));
    outerArc.classList.add("is-offline");
    outerSub.setAttribute("fill", "#F87171");
    outerSub.textContent = "PROXY AUTH ERROR · CHECK TOKEN";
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
  setState("dialTimer", setInterval(() => {
    if (state.overview && state.overview.oauth && (state.overview.oauth.pending_count || 0) > 0) {
      updateOuterOAuthArc(state.overview);
    }
  }, 1000));
}

export function stopDialTimer() {
  if (state.dialTimer) {
    clearInterval(state.dialTimer);
    setState("dialTimer", null);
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

  const isFault = g.dataset.fault === "1" || g.classList.contains("is-fault");
  pop.classList.toggle("is-fault", isFault);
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

