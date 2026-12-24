import { state, $, SVG_NS } from "./state.js";
import { apiFetch } from "./api.js";
import { updateTesterEndpointPreview } from "./tester.js";

export async function loadOverview() {
  const res = await apiFetch("/api/overview");
  if (!res.ok || !res.data) return;
  state.overview = res.data;
  renderTopBar(res.data);
  renderAstrolabe(res.data);
  renderWorkersAndSessions(res.data);
  updateTesterEndpointPreview();
}

export function renderTopBar(ov) {
  const iso = ov.isolation || {};
  $("badge-admin-text").textContent = `SEALED ${iso.admin_bind || "127.0.0.1:8030"} Local Only`;
  const proxyPort = (iso.proxy_bind || "127.0.0.1:8020").split(":").pop();
  const bridgePort = (iso.bridge_bind || "127.0.0.1:8010").split(":").pop();

  $("badge-proxy-text").textContent = iso.proxy_reachable
    ? `Port ${proxyPort} Tunnel Isolated`
    : `Port ${proxyPort} Offline`;
  const dotProxy = $("dot-proxy");
  dotProxy.className = "badge-dot " + (iso.proxy_reachable ? "dot-brass" : "dot-eclipse");

  $("badge-bridge-text").textContent = iso.bridge_reachable
    ? `BRIDGE :${bridgePort} OK`
    : `BRIDGE :${bridgePort} OFFLINE`;
  const dotBridge = $("dot-bridge");
  dotBridge.className = "badge-dot " + (iso.bridge_reachable ? "dot-brass" : "dot-eclipse");

  // Populate server selector
  const switcher = $("mcp-switcher");
  const servers = ov.servers || [];
  const existingIds = servers.map((s) => s.id);
  if (!existingIds.includes(state.selectedServerId)) {
    state.selectedServerId = ov.default_server || (existingIds[0] || "default");
  }
  const prevVal = state.selectedServerId;
  switcher.textContent = "";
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

export function renderAstrolabe(ov) {
  $("telemetry-epoch").textContent = `EPOCH ${ov.epoch || "—"}`;
  const iso = ov.isolation || {};
  const oauth = ov.oauth || {};
  const srvHealth = getSelectedServerHealth(ov);

  const proxyPort = (iso.proxy_bind || "127.0.0.1:8020").split(":").pop();
  const bridgeAddr = iso.bridge_bind || "127.0.0.1:8010";
  $("svg-outer-label").textContent = `${proxyPort} · OAUTH GATEWAY`;

  const outerArc = $("ring-outer-arc");
  const outerSub = $("svg-outer-sublabel");
  if (!iso.proxy_reachable) {
    outerArc.setAttribute("stroke", "#DC2626");
    outerArc.setAttribute("stroke-dasharray", "120 1005");
    outerSub.setAttribute("fill", "#DC2626");
    outerSub.textContent = `PROXY OFFLINE · ${oauth.pending_count || 0} PENDING (STORE)`;
  } else if ((oauth.pending_count || 0) > 0) {
    outerArc.setAttribute("stroke", "#D4AF37");
    outerArc.setAttribute("stroke-dasharray", "820 1005");
    outerSub.setAttribute("fill", "#F2CA50");
    outerSub.textContent = `COVENANT ACTIVE · ${oauth.pending_count} PENDING`;
  } else {
    outerArc.setAttribute("stroke", "#D4AF37");
    outerArc.setAttribute("stroke-dasharray", "502 1005");
    outerSub.setAttribute("fill", "#D4AF37");
    outerSub.textContent = `PROXY SEALED · ${oauth.tokens_count || 0} TOKENS`;
  }

  // Highlight handshake nodes proportionally to clients/pending
  const nodes = $("svg-handshake-nodes").querySelectorAll("circle");
  const activeNodes = iso.proxy_reachable ? Math.min(8, Math.max(1, (oauth.clients_count || 0) + (oauth.pending_count || 0))) : 0;
  nodes.forEach((node, idx) => {
    if (!iso.proxy_reachable) {
      node.setAttribute("fill", "#2A0F12");
      node.setAttribute("stroke", "#DC2626");
    } else if (idx < activeNodes) {
      node.setAttribute("fill", "#D4AF37");
      node.setAttribute("stroke", "#F2CA50");
    } else {
      node.setAttribute("fill", "#12141A");
      node.setAttribute("stroke", "#4A4228");
    }
  });

  // Inner ring (Bridge)
  const innerRing = $("ring-inner-base");
  $("svg-core-addr").textContent = bridgeAddr;
  const coreState = $("svg-core-state");
  if (iso.bridge_reachable) {
    innerRing.setAttribute("stroke", "#D4AF37");
    coreState.setAttribute("fill", "#D4AF37");
    coreState.textContent = "LOOPBACK SEALED";
  } else {
    innerRing.setAttribute("stroke", "#DC2626");
    coreState.setAttribute("fill", "#DC2626");
    coreState.textContent = "ECLIPSE · OFFLINE";
  }

  // Dynamic 0..N-1 worker satellite runes via polar coordinates
  const workersGroup = $("svg-worker-runes");
  workersGroup.textContent = "";

  const workers = (srvHealth && Array.isArray(srvHealth.workers)) ? srvHealth.workers : [];
  const configuredSrv = (ov.servers || []).find((s) => s.id === state.selectedServerId);
  const poolSize = (srvHealth && srvHealth.pool_size) || workers.length || (configuredSrv ? configuredSrv.pool_size : 0);
  const count = Math.max(poolSize, workers.length);

  let busyCount = 0;
  const orbitRadius = 128;
  for (let i = 0; i < count; i++) {
    const w = workers[i] || { slot: i, alive: false, initialized: false, in_flight: 0 };
    const isBusy = (w.in_flight || 0) > 0 || (w.active_streams || 0) > 0;
    const isFault = iso.bridge_reachable && w.pid && !w.alive;
    if (isBusy) busyCount += 1;

    const angle = -Math.PI / 2 + (2 * Math.PI * i) / Math.max(count, 1);
    const x = 200 + orbitRadius * Math.cos(angle);
    const y = 200 + orbitRadius * Math.sin(angle);

    const g = document.createElementNS(SVG_NS, "g");
    g.setAttribute("transform", `translate(${x.toFixed(1)}, ${y.toFixed(1)})`);
    if (isBusy) {
      g.setAttribute("filter", "url(#brass-glow)");
    }

    const poly = document.createElementNS(SVG_NS, "polygon");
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
    g.appendChild(poly);

    const label = document.createElementNS(SVG_NS, "text");
    label.setAttribute("x", "0");
    label.setAttribute("y", y < 200 ? "-14" : "20");
    label.setAttribute("text-anchor", "middle");
    label.setAttribute("class", "svg-rune-label");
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
    label.textContent = `W${w.slot !== undefined ? w.slot : i}·${statusLabel}`;
    g.appendChild(label);
    workersGroup.appendChild(g);
  }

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
  $("workers-meta").textContent = `/mcp/${state.selectedServerId} · ${poolSize} slots`;

  workersTbody.textContent = "";
  if (!ov.isolation || !ov.isolation.bridge_reachable) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 9;
    td.className = "empty-cell text-eclipse";
    td.textContent = `Bridge unreachable (${ov.bridge_error || "connection refused"})`;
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
      const isBusy = (w.in_flight || 0) > 0 || (w.active_streams || 0) > 0;
      const stateText = isBusy ? "BUSY" : (w.alive ? (w.initialized ? "IDLE" : "INIT") : "COLD");
      const pillClass = isBusy ? "state-pill is-busy" : ((!w.alive && w.pid) ? "state-pill is-error" : "state-pill");

      const cells = [
        `SLOT_${String(w.slot).padStart(2, "0")}`,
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
          span.textContent = stateText;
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
