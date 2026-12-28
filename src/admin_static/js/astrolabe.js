import { state, $, SVG_NS, setState } from "./state.js";
import { renderCelestialAlmanac } from "./almanac.js";
import {
  setRuneHandlers,
  hideRunePopover,
  reconcileWorkerRunes,
} from "./astrolabe_runes.js";

export { hideRunePopover };

const OUTER_RING_RADIUS = 160;
const OUTER_CIRC = 2 * Math.PI * OUTER_RING_RADIUS;

let getSelectedServerHealthHandler = null;

export function setAstrolabeHandlers({
  getSelectedServerHealth,
  selectWorkerSlot,
  setWorkerRowHover,
  jumpToFaultLogs,
} = {}) {
  if (getSelectedServerHealth !== undefined) {
    getSelectedServerHealthHandler = typeof getSelectedServerHealth === "function" ? getSelectedServerHealth : null;
  }
  setRuneHandlers({ selectWorkerSlot, setWorkerRowHover, jumpToFaultLogs });
}

export function syncAstrolabeUnifiedStatus(status) {
  const svg = $("astrolabe-svg");
  if (!svg) return;
  svg.classList.remove("is-status-ready", "is-status-waiting", "is-status-needs-action");
  if (!status) {
    svg.removeAttribute("data-unified-status");
    return;
  }
  const normalized = String(status);
  svg.setAttribute("data-unified-status", normalized);
  if (normalized === "ready") {
    svg.classList.add("is-status-ready");
  } else if (normalized === "waiting_auth") {
    svg.classList.add("is-status-waiting");
  } else {
    svg.classList.add("is-status-needs-action");
  }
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
    el.setAttribute("fill", "#B8A258");
    el.setAttribute("class", "svg-degree-mark");
    el.textContent = text;
    ticksGroup.appendChild(el);
  });
}

export function renderAstrolabe(ov) {
  ensureAstrolabeTicks();
  $("telemetry-epoch").textContent = `EPOCH ${ov.epoch || "—"}`;
  const iso = ov.isolation || {};
  const oauth = ov.oauth || {};
  const srvHealth = getSelectedServerHealthHandler ? getSelectedServerHealthHandler(ov) : null;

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
  const { busyCount, count } = reconcileWorkerRunes(workersGroup, { iso, srvHealth, ov });

  // Bottom KPIs
  const activeSessions = (srvHealth && srvHealth.active_sessions) || 0;
  $("kpi-sessions").textContent = String(activeSessions).padStart(2, "0");
  $("kpi-capacity").textContent = `${busyCount} / ${count}`;
  const pollKpi = $("kpi-polling");
  pollKpi.textContent = state.pollingPaused ? "PAUSED" : "LIVE";
  pollKpi.classList.toggle("text-brass", !state.pollingPaused);
  pollKpi.classList.toggle("text-muted", state.pollingPaused);

  if (state.simpleHome && state.simpleHome.status) {
    syncAstrolabeUnifiedStatus(state.simpleHome.status);
  }
  renderCelestialAlmanac(ov);
}
