"use strict";

(() => {
  const SVG_NS = "http://www.w3.org/2000/svg";
  const MASKED_PLACEHOLDER = "••••••••";
  const POLL_INTERVAL_MS = 3000;

  const state = {
    authenticated: false,
    csrfToken: "",
    activeTab: "workers",
    selectedServerId: "default",
    widgetMode: false,
    pollingPaused: false,
    pollTimer: null,
    overview: null,
    serversData: null,
    editingServerId: null,
    oauthState: null,
    logEntries: [],
    bridgeAfter: 0,
    proxyAfter: 0,
    logService: "all",
    logLevel: "",
    logQuery: "",
    testTarget: "bridge",
    testResult: null,
    selectedStepIdx: 0,
    inspectorTab: "response",
  };

  const $ = (id) => document.getElementById(id);

  // ---- API helper ----
  async function apiFetch(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    const headers = Object.assign({}, options.headers || {});
    if (method !== "GET" && method !== "HEAD") {
      headers["Content-Type"] = "application/json";
      if (state.csrfToken && path !== "/api/auth/login") {
        headers["X-CSRF-Token"] = state.csrfToken;
      }
    }
    const resp = await fetch(path, {
      method,
      headers,
      credentials: "same-origin",
      body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
    });
    let data = null;
    try {
      data = await resp.json();
    } catch (_) {
      data = null;
    }
    if (resp.status === 401 && path !== "/api/auth/login" && path !== "/api/auth/session") {
      handleSessionExpired();
    }
    return { ok: resp.ok, status: resp.status, data };
  }

  let toastTimer = null;
  function showToast(message, isError = false) {
    const el = $("global-toast");
    el.textContent = message;
    el.classList.toggle("is-error", isError);
    el.classList.remove("hidden");
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 4200);
  }

  function handleSessionExpired() {
    state.authenticated = false;
    state.csrfToken = "";
    stopPolling();
    $("app-shell").classList.add("hidden");
    $("login-gate").classList.remove("hidden");
    $("owner-code-input").focus();
  }

  // ---- Authentication ----
  async function checkSession() {
    const res = await apiFetch("/api/auth/session");
    if (res.ok && res.data && res.data.authenticated) {
      state.authenticated = true;
      state.csrfToken = res.data.csrf_token || "";
      enterApp();
    } else {
      handleSessionExpired();
    }
  }

  async function submitLogin(evt) {
    evt.preventDefault();
    const errEl = $("login-error");
    errEl.classList.add("hidden");
    const code = $("owner-code-input").value.trim();
    if (!code) return;
    const res = await apiFetch("/api/auth/login", {
      method: "POST",
      body: { owner_code: code },
    });
    if (res.ok && res.data && res.data.ok) {
      $("owner-code-input").value = "";
      state.authenticated = true;
      state.csrfToken = res.data.csrf_token || "";
      enterApp();
    } else {
      errEl.textContent = (res.data && res.data.error) ? `Authentication failed: ${res.data.error}` : "Invalid owner_code";
      errEl.classList.remove("hidden");
    }
  }

  async function logout() {
    await apiFetch("/api/auth/logout", { method: "POST", body: {} });
    handleSessionExpired();
  }

  function enterApp() {
    $("login-gate").classList.add("hidden");
    $("app-shell").classList.remove("hidden");
    refreshAll();
    startPolling();
  }

  // ---- Polling ----
  function startPolling() {
    stopPolling();
    state.pollTimer = setInterval(() => {
      if (!state.pollingPaused && state.authenticated) {
        pollTelemetryAndLogs();
      }
    }, POLL_INTERVAL_MS);
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  async function refreshAll() {
    await Promise.all([
      pollTelemetryAndLogs(),
      loadServers(),
      loadOAuthState(),
    ]);
  }

  async function pollTelemetryAndLogs() {
    await Promise.all([loadOverview(), loadLogs()]);
    if (state.activeTab === "oauth") {
      await loadOAuthState();
    }
  }

  // ---- Overview & Astrolabe SVG ----
  async function loadOverview() {
    const res = await apiFetch("/api/overview");
    if (!res.ok || !res.data) return;
    state.overview = res.data;
    renderTopBar(res.data);
    renderAstrolabe(res.data);
    renderWorkersAndSessions(res.data);
    updateTesterEndpointPreview();
  }

  function renderTopBar(ov) {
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

  function getSelectedServerHealth(ov) {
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

  function renderAstrolabe(ov) {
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

  function renderWorkersAndSessions(ov) {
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

  // ---- Wire Logs ----
  async function loadLogs() {
    const params = new URLSearchParams({
      bridge_after: String(state.bridgeAfter),
      proxy_after: String(state.proxyAfter),
      limit: "150",
      service: "all",
    });
    const res = await apiFetch(`/api/logs?${params.toString()}`);
    if (!res.ok || !res.data) return;
    if (typeof res.data.bridge_next_seq === "number") {
      state.bridgeAfter = Math.max(state.bridgeAfter, res.data.bridge_next_seq);
    }
    if (typeof res.data.proxy_next_seq === "number") {
      state.proxyAfter = Math.max(state.proxyAfter, res.data.proxy_next_seq);
    }
    if (Array.isArray(res.data.entries) && res.data.entries.length > 0) {
      state.logEntries = state.logEntries.concat(res.data.entries);
      if (state.logEntries.length > 400) {
        state.logEntries = state.logEntries.slice(-400);
      }
      renderLogs();
    }
  }

  function renderLogs() {
    const container = $("wire-log-stream");
    container.textContent = "";
    const q = state.logQuery.toLowerCase();
    const filtered = state.logEntries.filter((e) => {
      if (state.logService !== "all" && e.service !== state.logService) return false;
      if (state.logLevel && e.level !== state.logLevel) return false;
      if (q) {
        const text = `${e.service} ${e.level} ${e.message}`.toLowerCase();
        if (!text.includes(q)) return false;
      }
      return true;
    });

    if (filtered.length === 0) {
      const div = document.createElement("div");
      div.className = "empty-cell";
      div.textContent = "No matching wire log entries.";
      container.appendChild(div);
      return;
    }

    filtered.forEach((e) => {
      const row = document.createElement("div");
      const isErr = e.level === "ERROR" || e.level === "ERR";
      row.className = "log-row" + (isErr ? " is-error" : "");

      const ts = document.createElement("span");
      ts.className = "log-ts";
      ts.textContent = (e.ts || "").replace("T", " ").replace("Z", "");

      const svc = document.createElement("span");
      svc.className = "log-svc " + (e.service === "bridge" ? "log-svc-bridge" : "log-svc-proxy");
      svc.textContent = `[${(e.service || "sys").toUpperCase()}:${e.level || "INFO"}]`;

      const msg = document.createElement("span");
      msg.className = "log-msg";
      msg.textContent = e.message || "";

      row.appendChild(ts);
      row.appendChild(svc);
      row.appendChild(msg);
      container.appendChild(row);
    });
    container.scrollTop = container.scrollHeight;
  }

  // ---- TAB 2: MCP Servers ----
  async function loadServers() {
    const res = await apiFetch("/api/servers");
    if (!res.ok || !res.data) return;
    state.serversData = res.data;
    renderServersList(res.data);
  }

  function renderServersList(data) {
    const list = $("servers-list");
    list.textContent = "";
    const servers = data.servers || [];
    if (servers.length === 0) {
      const div = document.createElement("div");
      div.className = "empty-cell mono";
      div.textContent = "No MCP servers configured.";
      list.appendChild(div);
      return;
    }
    servers.forEach((srv) => {
      const item = document.createElement("div");
      item.className = "server-item";

      const info = document.createElement("div");
      const title = document.createElement("div");
      title.className = "server-item-title mono";
      title.textContent = srv.endpoint_path;

      if (srv.is_default) {
        const tag = document.createElement("span");
        tag.className = "badge-tag";
        tag.textContent = "DEFAULT";
        title.appendChild(tag);
      }
      if (!srv.enabled) {
        const tag = document.createElement("span");
        tag.className = "state-pill is-error";
        tag.textContent = "DISABLED";
        title.appendChild(tag);
      }

      const sub = document.createElement("div");
      sub.className = "server-item-sub mono";
      const envCount = (srv.env_keys || []).length;
      sub.textContent = `${srv.command} ${(srv.args || []).join(" ")} · pool=${srv.pool_size} · env_keys=${envCount}`;
      info.appendChild(title);
      info.appendChild(sub);

      const actions = document.createElement("div");
      actions.className = "action-row";

      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "btn btn-outline-sm mono";
      copyBtn.textContent = "Copy URL";
      copyBtn.addEventListener("click", () => {
        const urlToCopy = srv.public_url || srv.local_url || srv.endpoint_path;
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(urlToCopy).then(
            () => showToast(`Copied ${urlToCopy}`),
            () => showToast(urlToCopy)
          );
        } else {
          showToast(urlToCopy);
        }
      });

      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn btn-brass-outline-sm mono";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", () => populateServerForm(srv));

      const delBtn = document.createElement("button");
      delBtn.type = "button";
      delBtn.className = "btn btn-eclipse-sm mono";
      delBtn.textContent = "Delete";
      delBtn.addEventListener("click", () => deleteServer(srv.id));

      actions.appendChild(copyBtn);
      actions.appendChild(editBtn);
      actions.appendChild(delBtn);

      item.appendChild(info);
      item.appendChild(actions);
      list.appendChild(item);
    });
  }

  function addEnvRow(key = "", value = "", isMaskedExisting = false) {
    const container = $("env-rows");
    const row = document.createElement("div");
    row.className = "env-row";
    row.dataset.maskedExisting = isMaskedExisting ? "1" : "0";

    const kInput = document.createElement("input");
    kInput.type = "text";
    kInput.className = "input-field mono env-key-input";
    kInput.placeholder = "ENV_KEY";
    kInput.value = key;

    const vInput = document.createElement("input");
    vInput.type = "text";
    vInput.className = "input-field mono env-val-input";
    vInput.placeholder = isMaskedExisting ? "Unchanged (masked)" : "value";
    vInput.value = isMaskedExisting ? MASKED_PLACEHOLDER : value;
    vInput.addEventListener("input", () => {
      if (vInput.value !== MASKED_PLACEHOLDER) {
        row.dataset.maskedExisting = "0";
      }
    });

    const rmBtn = document.createElement("button");
    rmBtn.type = "button";
    rmBtn.className = "btn btn-eclipse-sm mono";
    rmBtn.textContent = "Remove";
    rmBtn.addEventListener("click", () => row.remove());

    row.appendChild(kInput);
    row.appendChild(vInput);
    row.appendChild(rmBtn);
    container.appendChild(row);
  }

  function populateServerForm(srv) {
    state.editingServerId = srv.id;
    $("server-form-title").textContent = `EDIT SERVER: /mcp/${srv.id}`;
    $("server-form-mode-badge").textContent = "EDIT";
    $("srv-id").value = srv.id;
    $("srv-id").disabled = true;
    $("srv-command").value = srv.command || "";
    $("srv-args").value = (srv.args || []).join("\n");
    $("srv-cwd").value = srv.cwd || "";
    $("srv-description").value = srv.description || "";
    $("srv-pool-size").value = String(srv.pool_size || 4);
    $("srv-idle-ttl").value = String(srv.idle_ttl !== undefined ? srv.idle_ttl : 300);
    $("srv-enabled").checked = srv.enabled !== false;
    $("srv-default").checked = Boolean(srv.is_default);

    $("env-rows").textContent = "";
    (srv.env_masked || []).forEach((e) => addEnvRow(e.key, MASKED_PLACEHOLDER, true));
  }

  function resetServerForm() {
    state.editingServerId = null;
    $("server-form-title").textContent = "ADD NEW MCP SERVER";
    $("server-form-mode-badge").textContent = "CREATE";
    $("srv-id").disabled = false;
    $("srv-id").value = "";
    $("srv-command").value = "";
    $("srv-args").value = "";
    $("srv-cwd").value = "";
    $("srv-description").value = "";
    $("srv-pool-size").value = "4";
    $("srv-idle-ttl").value = "300";
    $("srv-enabled").checked = true;
    $("srv-default").checked = false;
    $("env-rows").textContent = "";
  }

  function showReloadBanner(reloadInfo, prefix) {
    const banner = $("servers-reload-banner");
    if (!reloadInfo) {
      banner.classList.add("hidden");
      return;
    }
    banner.classList.remove("hidden");
    if (reloadInfo.reloaded) {
      banner.classList.remove("is-error");
      banner.textContent = `${prefix} — Bridge hot-reloaded (${(reloadInfo.servers || []).length} servers, default=${reloadInfo.default_server || "—"}).`;
    } else {
      banner.classList.add("is-error");
      banner.textContent = `${prefix} — Saved to disk, but Bridge reload failed: ${reloadInfo.error || "bridge offline"}.`;
    }
  }

  async function saveServerForm(evt) {
    evt.preventDefault();
    const id = $("srv-id").value.trim();
    const command = $("srv-command").value.trim();
    const args = $("srv-args").value.split("\n").map((s) => s.trim()).filter(Boolean);
    const cwd = $("srv-cwd").value.trim() || null;
    const description = $("srv-description").value.trim();
    const pool_size = parseInt($("srv-pool-size").value, 10) || 4;
    const idle_ttl = parseFloat($("srv-idle-ttl").value) || 0;
    const enabled = $("srv-enabled").checked;
    const is_default = $("srv-default").checked;

    const env_entries = [];
    $("env-rows").querySelectorAll(".env-row").forEach((row) => {
      const k = row.querySelector(".env-key-input").value.trim();
      const v = row.querySelector(".env-val-input").value;
      if (!k) return;
      const keep = row.dataset.maskedExisting === "1" && v === MASKED_PLACEHOLDER;
      env_entries.push({ key: k, value: v, keep });
    });

    const payload = { id, command, args, cwd, description, pool_size, idle_ttl, enabled, is_default, env_entries };
    const isEdit = Boolean(state.editingServerId);
    const url = isEdit ? `/api/servers/${encodeURIComponent(state.editingServerId)}` : "/api/servers";
    const method = isEdit ? "PUT" : "POST";

    const res = await apiFetch(url, { method, body: payload });
    if (res.ok && res.data) {
      showReloadBanner(res.data.reload, isEdit ? `Updated /mcp/${id}` : `Created /mcp/${id}`);
      showToast(isEdit ? `Server ${id} saved` : `Server ${id} created`);
      await Promise.all([loadServers(), loadOverview()]);
    } else {
      showToast((res.data && (res.data.detail || res.data.error)) || "Failed to save server", true);
    }
  }

  async function deleteServer(id) {
    const res = await apiFetch(`/api/servers/${encodeURIComponent(id)}`, { method: "DELETE" });
    if (res.ok && res.data) {
      showReloadBanner(res.data.reload, `Deleted /mcp/${id}`);
      showToast(`Deleted /mcp/${id}`);
      if (state.editingServerId === id) resetServerForm();
      await Promise.all([loadServers(), loadOverview()]);
    } else {
      showToast((res.data && (res.data.detail || res.data.error)) || "Delete failed", true);
    }
  }

  async function runImport(dryRun) {
    const out = $("import-result");
    out.classList.remove("hidden");
    let parsed;
    try {
      parsed = JSON.parse($("import-json-input").value);
    } catch (e) {
      out.textContent = `Invalid JSON: ${e.message}`;
      return;
    }
    const res = await apiFetch("/api/servers/import", {
      method: "POST",
      body: {
        config: parsed,
        mode: $("import-mode").value,
        dry_run: dryRun,
      },
    });
    if (res.ok && res.data) {
      const d = res.data;
      const conflicts = (d.conflicts || []).length ? ` Conflicts (will overwrite): ${d.conflicts.join(", ")}.` : "";
      out.textContent = `${dryRun ? "[DRY-RUN]" : "[IMPORTED]"} ${d.imported_ids.length} server(s): ${d.imported_ids.join(", ")}. Default: ${d.default_server}.${conflicts}`;
      if (!dryRun) {
        showReloadBanner(d.reload, `Imported ${d.imported_ids.length} server(s)`);
        await Promise.all([loadServers(), loadOverview()]);
      }
    } else {
      out.textContent = `Error: ${(res.data && (res.data.detail || res.data.error)) || "Import failed"}`;
    }
  }

  async function reloadBridgeManual() {
    const res = await apiFetch("/api/servers/reload", { method: "POST", body: {} });
    showReloadBanner(res.data || { reloaded: false, error: `HTTP ${res.status}` }, "Manual Reload");
    await loadOverview();
  }

  // ---- TAB 3: OAuth & Clients ----
  async function loadOAuthState() {
    const res = await apiFetch("/api/oauth/state");
    if (!res.ok || !res.data) return;
    state.oauthState = res.data;
    renderOAuthState(res.data);
  }

  function formatRemaining(expiresAt) {
    if (!expiresAt) return "—";
    const diff = Math.max(0, Math.floor(expiresAt - Date.now() / 1000));
    if (diff === 0) return "EXPIRED";
    if (diff < 60) return `${diff}s`;
    if (diff < 3600) return `${Math.floor(diff / 60)}m ${diff % 60}s`;
    const hrs = Math.floor(diff / 3600);
    if (hrs < 48) return `${hrs}h ${Math.floor((diff % 3600) / 60)}m`;
    return `${Math.floor(hrs / 24)}d`;
  }

  function renderOAuthState(data) {
    const sourceBadge = $("oauth-source-badge");
    const isProxy = data.source === "proxy";
    sourceBadge.textContent = isProxy ? "SOURCE: LIVE PROXY" : "SOURCE: OFFLINE STORE";

    const pending = data.pending || [];
    const clients = data.clients || [];
    const tokens = data.tokens || [];

    $("oauth-pending-count").textContent = `${pending.length} pending`;
    $("oauth-clients-count").textContent = `${clients.length} clients`;
    $("oauth-tokens-count").textContent = `${tokens.length} tokens`;

    // Pending Tarot Covenant cards
    const grid = $("oauth-pending-grid");
    grid.textContent = "";
    if (pending.length === 0) {
      const div = document.createElement("div");
      div.className = "empty-cell mono";
      div.textContent = "No pending OAuth authorization requests.";
      grid.appendChild(div);
    } else {
      pending.forEach((req) => {
        const card = document.createElement("div");
        card.className = "covenant-card";

        const inner = document.createElement("div");
        inner.className = "covenant-inner";

        ["star-tl", "star-tr", "star-bl", "star-br"].forEach((pos) => {
          const star = document.createElement("span");
          star.className = `covenant-star ${pos}`;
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
        cName.textContent = req.client_name || req.client_id;
        header.appendChild(hTitle);
        header.appendChild(cName);

        const meta = document.createElement("div");
        meta.className = "covenant-meta mono";
        const rows = [
          ["Resource", req.resource || "/mcp"],
          ["Client ID", req.client_id],
          ["Scope", req.scope || "—"],
          ["PKCE", req.code_challenge_method || "S256"],
          ["Redirect", req.redirect_host_trusted ? "TRUSTED" : "UNTRUSTED"],
          ["Expires In", formatRemaining(req.expires_at)],
        ];
        rows.forEach(([k, v]) => {
          const kv = document.createElement("div");
          kv.className = "covenant-kv";
          const kl = document.createElement("span");
          kl.className = "covenant-kv-label";
          kl.textContent = k;
          const kvv = document.createElement("span");
          kvv.className = "covenant-kv-val" + (k === "Resource" ? " text-brass" : (k === "Redirect" && v === "UNTRUSTED" ? " text-eclipse" : ""));
          kvv.textContent = v;
          kv.appendChild(kl);
          kv.appendChild(kvv);
          meta.appendChild(kv);
        });

        const actions = document.createElement("div");
        actions.className = "covenant-actions";

        const approveBtn = document.createElement("button");
        approveBtn.type = "button";
        approveBtn.className = "btn-seal-approve";
        approveBtn.textContent = "APPROVE";
        approveBtn.addEventListener("click", () => handlePendingAction(req.request_id, "approve"));

        const denyBtn = document.createElement("button");
        denyBtn.type = "button";
        denyBtn.className = "btn btn-eclipse-sm mono";
        denyBtn.textContent = "Deny";
        denyBtn.addEventListener("click", () => handlePendingAction(req.request_id, "deny"));

        actions.appendChild(approveBtn);
        actions.appendChild(denyBtn);

        inner.appendChild(header);
        inner.appendChild(meta);
        inner.appendChild(actions);
        card.appendChild(inner);
        grid.appendChild(card);
      });
    }

    // Registered Clients
    const cTbody = $("oauth-clients-tbody");
    cTbody.textContent = "";
    if (clients.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.className = "empty-cell";
      td.textContent = "No registered OAuth clients.";
      tr.appendChild(td);
      cTbody.appendChild(tr);
    } else {
      clients.forEach((cli) => {
        const tr = document.createElement("tr");
        const vals = [
          `${cli.client_name || "Unnamed"} (${cli.client_id})`,
          cli.auth_method || "—",
          cli.has_secret ? "CONFIGURED" : "PUBLIC",
          (cli.redirect_uris || []).join(", ") || "—",
        ];
        vals.forEach((v) => {
          const td = document.createElement("td");
          td.textContent = v;
          tr.appendChild(td);
        });
        const actTd = document.createElement("td");
        const revBtn = document.createElement("button");
        revBtn.type = "button";
        revBtn.className = "btn btn-eclipse-sm mono";
        revBtn.textContent = "Revoke Client";
        revBtn.addEventListener("click", () => revokeClient(cli.client_id));
        actTd.appendChild(revBtn);
        tr.appendChild(actTd);
        cTbody.appendChild(tr);
      });
    }

    // Active Tokens
    const tTbody = $("oauth-tokens-tbody");
    tTbody.textContent = "";
    if (tokens.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 7;
      td.className = "empty-cell";
      td.textContent = "No active access or refresh tokens.";
      tr.appendChild(td);
      tTbody.appendChild(tr);
    } else {
      tokens.forEach((tok) => {
        const tr = document.createElement("tr");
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
          const td = document.createElement("td");
          if (idx === 5 && tok.non_expiring) {
            const pill = document.createElement("span");
            pill.className = "state-pill is-busy";
            pill.textContent = "NON-EXPIRING";
            td.appendChild(pill);
          } else {
            td.textContent = v;
          }
          tr.appendChild(td);
        });
        const actTd = document.createElement("td");
        const revBtn = document.createElement("button");
        revBtn.type = "button";
        revBtn.className = "btn btn-eclipse-sm mono";
        revBtn.textContent = "Revoke";
        revBtn.addEventListener("click", () => revokeSingleToken(tok.token_id));
        actTd.appendChild(revBtn);
        tr.appendChild(actTd);
        tTbody.appendChild(tr);
      });
    }
  }

  async function handlePendingAction(requestId, action) {
    const res = await apiFetch(`/api/oauth/pending/${encodeURIComponent(requestId)}/${action}`, {
      method: "POST",
      body: {},
    });
    if (res.ok && res.data) {
      showToast(`OAuth request ${action === "approve" ? "approved" : "denied"}`);
      const banner = $("oauth-redirect-banner");
      if (action === "approve" && res.data.redirect_url) {
        banner.classList.remove("hidden", "is-error");
        banner.textContent = `Approved Redirect URL: ${res.data.redirect_url}`;
      }
      await Promise.all([loadOAuthState(), loadOverview()]);
    } else {
      showToast((res.data && (res.data.detail || res.data.error)) || `Failed to ${action}`, true);
    }
  }

  async function revokeClient(clientId) {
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
  }

  async function revokeSingleToken(tokenId) {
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
  }

  async function revokeAllTokens() {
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
  }

  // ---- TAB 4: Endpoint Tester ----
  function updateTesterEndpointPreview() {
    const iso = (state.overview && state.overview.isolation) || {};
    const bind = state.testTarget === "bridge"
      ? (iso.bridge_bind || "127.0.0.1:8010")
      : (iso.proxy_bind || "127.0.0.1:8020");
    $("tester-endpoint-preview").textContent = `${bind}/mcp/${state.selectedServerId}`;
  }

  async function runEndpointTest(withToolCall) {
    const payload = {
      server_id: state.selectedServerId,
      target: state.testTarget,
      protocol_version: $("tester-protocol").value.trim() || "2025-03-26",
      accept: $("tester-accept").value,
    };

    if (withToolCall) {
      const toolName = $("tester-tool-select").value.trim();
      if (!toolName) {
        showToast("Select a discovered tool first", true);
        return;
      }
      if (!$("tester-confirm-call").checked) {
        showToast("Check the confirmation box before calling tools/call", true);
        return;
      }
      let parsedArgs = {};
      try {
        parsedArgs = JSON.parse($("tester-tool-args").value || "{}");
      } catch (e) {
        showToast(`Invalid JSON arguments: ${e.message}`, true);
        return;
      }
      payload.tool_name = toolName;
      payload.tool_args = parsedArgs;
      payload.confirm_tool_call = true;
    }

    const smokeBtn = $("btn-run-smoke");
    const callBtn = $("btn-run-tool-call");
    smokeBtn.disabled = true;
    callBtn.disabled = true;
    try {
      const res = await apiFetch("/api/mcp-test/run", { method: "POST", body: payload });
      if (!res.ok || !res.data) {
        showToast((res.data && (res.data.detail || res.data.error)) || `Test failed (HTTP ${res.status})`, true);
        return;
      }
      state.testResult = res.data;
      state.selectedStepIdx = 0;
      renderTestResult(res.data);
      showToast(res.data.ok ? "MCP diagnostic succeeded" : "MCP diagnostic completed with errors", !res.data.ok);
    } finally {
      smokeBtn.disabled = false;
      callBtn.disabled = false;
    }
  }

  function renderTestResult(result) {
    const tools = result.tools || [];
    $("tester-tools-count").textContent = `${tools.length} tools discovered`;
    const sel = $("tester-tool-select");
    const prevTool = sel.value;
    sel.textContent = "";
    if (tools.length === 0) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = "-- No tools discovered --";
      sel.appendChild(opt);
    } else {
      tools.forEach((t) => {
        const opt = document.createElement("option");
        opt.value = t.name || "";
        opt.textContent = t.name + (t.description ? ` — ${t.description.slice(0, 60)}` : "");
        sel.appendChild(opt);
      });
      if (prevTool && tools.some((t) => t.name === prevTool)) {
        sel.value = prevTool;
      }
    }

    $("tester-cleanup-badge").classList.toggle("hidden", !result.session_cleaned);

    const list = $("tester-steps-list");
    list.textContent = "";
    const steps = result.steps || [];
    steps.forEach((step, idx) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "step-item" + (idx === state.selectedStepIdx ? " active" : "");

      const left = document.createElement("span");
      const badge = document.createElement("span");
      badge.className = "state-pill " + (step.ok ? "is-busy" : "is-error");
      badge.textContent = step.ok ? `${step.status || "OK"}` : `${step.status || "ERR"}`;
      const nameSpan = document.createElement("span");
      nameSpan.textContent = ` ${step.step}`;
      left.appendChild(badge);
      left.appendChild(nameSpan);

      const latency = document.createElement("span");
      latency.className = "text-muted";
      latency.textContent = `${Number(step.latency_ms || 0).toFixed(1)}ms`;

      btn.appendChild(left);
      btn.appendChild(latency);
      btn.addEventListener("click", () => {
        state.selectedStepIdx = idx;
        renderTestResult(state.testResult);
      });
      list.appendChild(btn);
    });

    renderInspector();
  }

  function renderInspector() {
    const pre = $("tester-inspector-body");
    if (!state.testResult || !state.testResult.steps || !state.testResult.steps[state.selectedStepIdx]) {
      pre.textContent = "Select a lifecycle step to inspect redacted payloads and headers.";
      return;
    }
    const step = state.testResult.steps[state.selectedStepIdx];
    let obj;
    if (state.inspectorTab === "request") {
      obj = { method: step.method, path: step.path, body: step.request_body };
    } else if (state.inspectorTab === "headers") {
      obj = { request_headers: step.request_headers, response_headers: step.response_headers };
    } else {
      obj = step.error ? { error: step.error, status: step.status } : step.response_body;
    }
    pre.textContent = JSON.stringify(obj, null, 2);
  }

  // ---- Event Wiring ----
  function initEventListeners() {
    $("login-form").addEventListener("submit", submitLogin);
    $("logout-btn").addEventListener("click", logout);

    $("mcp-switcher").addEventListener("change", (evt) => {
      state.selectedServerId = evt.target.value;
      if (state.overview) {
        renderAstrolabe(state.overview);
        renderWorkersAndSessions(state.overview);
      }
      updateTesterEndpointPreview();
    });

    $("widget-view-btn").addEventListener("click", () => {
      state.widgetMode = !state.widgetMode;
      $("workspace").classList.toggle("widget-mode", state.widgetMode);
      $("widget-view-btn").textContent = state.widgetMode ? "FULL VIEW" : "WIDGET VIEW";
    });

    // Right pane tabs
    document.querySelectorAll(".tab-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        const target = btn.dataset.tab;
        state.activeTab = target;
        document.querySelectorAll(".tab-btn").forEach((b) => {
          const isAct = b.dataset.tab === target;
          b.classList.toggle("active", isAct);
          b.setAttribute("aria-selected", isAct ? "true" : "false");
        });
        document.querySelectorAll(".tab-panel").forEach((p) => {
          p.classList.toggle("hidden", p.id !== `panel-${target}`);
        });
        if (target === "servers") loadServers();
        if (target === "oauth") loadOAuthState();
      });
    });

    // Log filters & polling controls
    document.querySelectorAll("[data-log-service]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.logService = btn.dataset.logService;
        document.querySelectorAll("[data-log-service]").forEach((b) => {
          b.classList.toggle("active", b.dataset.logService === state.logService);
        });
        renderLogs();
      });
    });

    $("log-level-filter").addEventListener("change", (evt) => {
      state.logLevel = evt.target.value;
      renderLogs();
    });

    $("log-search-input").addEventListener("input", (evt) => {
      state.logQuery = evt.target.value;
      renderLogs();
    });

    $("pause-polling-btn").addEventListener("click", () => {
      state.pollingPaused = !state.pollingPaused;
      $("pause-polling-btn").textContent = state.pollingPaused ? "Resume Polling" : "Pause Polling";
      if (state.overview) renderAstrolabe(state.overview);
    });

    $("clear-logs-btn").addEventListener("click", () => {
      state.logEntries = [];
      renderLogs();
    });

    // Servers tab controls
    $("btn-new-server").addEventListener("click", resetServerForm);
    $("btn-reset-server-form").addEventListener("click", resetServerForm);
    $("btn-add-env").addEventListener("click", () => addEnvRow("", "", false));
    $("server-form").addEventListener("submit", saveServerForm);
    $("btn-reload-bridge").addEventListener("click", reloadBridgeManual);

    $("btn-toggle-import").addEventListener("click", () => {
      $("import-panel").classList.toggle("hidden");
    });
    $("btn-close-import").addEventListener("click", () => {
      $("import-panel").classList.add("hidden");
    });
    $("btn-import-preview").addEventListener("click", () => runImport(true));
    $("btn-import-apply").addEventListener("click", () => runImport(false));

    // OAuth tab controls
    $("btn-refresh-oauth").addEventListener("click", loadOAuthState);
    $("btn-revoke-all-tokens").addEventListener("click", revokeAllTokens);

    // Endpoint Tester controls
    document.querySelectorAll("[data-test-target]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.testTarget = btn.dataset.testTarget;
        document.querySelectorAll("[data-test-target]").forEach((b) => {
          b.classList.toggle("active", b.dataset.testTarget === state.testTarget);
        });
        updateTesterEndpointPreview();
      });
    });

    $("btn-run-smoke").addEventListener("click", () => runEndpointTest(false));
    $("btn-run-tool-call").addEventListener("click", () => runEndpointTest(true));

    document.querySelectorAll("[data-inspector-tab]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.inspectorTab = btn.dataset.inspectorTab;
        document.querySelectorAll("[data-inspector-tab]").forEach((b) => {
          b.classList.toggle("active", b.dataset.inspectorTab === state.inspectorTab);
        });
        renderInspector();
      });
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initEventListeners();
    checkSession();
  });
})();
